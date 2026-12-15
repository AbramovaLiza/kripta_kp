using Microsoft.EntityFrameworkCore;
using Server.Data;
using Server.DTOs;
using Server.Entities;

namespace Server.Services;

public class FileService
{
    private readonly AppDbContext _db;

    // корневая директория, где лежат файлы пользователей
    private readonly string _storageRoot;

    public FileService(AppDbContext db, IWebHostEnvironment env, IConfiguration configuration)
    {
        _db = db;

        // путь берём из настроек, если его нет - папка storage рядом с проектом
        string configured = configuration["Storage:Path"] ?? Path.Combine(env.ContentRootPath, "storage");
        _storageRoot = Path.GetFullPath(configured);
        Directory.CreateDirectory(_storageRoot);
    }

    // список файлов пользователя
    public async Task<List<FileResponse>> ListFilesAsync(int userId)
    {
        return await _db.StoredFiles
            .Where(f => f.UserId == userId)
            .OrderBy(f => f.Id)
            .Select(f => new FileResponse(f.Id, f.FileName, f.FilePath, f.Size))
            .ToListAsync();
    }

    // сохраняем файл потоком на диск в папку пользователя, записываем его в базу
    public async Task<FileResponse> SaveFileAsync(int userId, string fileName, Stream content, CancellationToken cancellationToken)
    {
        // оставляем только имя файла без пути
        string safeName = Path.GetFileName(fileName);
        if (string.IsNullOrWhiteSpace(safeName))
            throw new ArgumentException("Имя файла не может быть пустым.", nameof(fileName));

        string userFolder = Path.Combine(_storageRoot, userId.ToString());
        Directory.CreateDirectory(userFolder);

        // на диске файл называется случайным именем, исходное имя хранится в базе
        string storedName = $"{Guid.NewGuid():N}.enc";
        string physicalPath = Path.Combine(userFolder, storedName);
        string virtualPath = $"/{userId}/{storedName}";

        bool fileCreated = false;
        try
        {
            await using (var output = new FileStream(physicalPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 64 * 1024, true))
            {
                fileCreated = true;
                await content.CopyToAsync(output, 64 * 1024, cancellationToken);
            }

            long size = new FileInfo(physicalPath).Length;
            if (size == 0)
                throw new ArgumentException("Файл не может быть пустым.");

            var stored = new StoredFile
            {
                UserId = userId,
                FileName = safeName,
                FilePath = virtualPath,
                Size = size
            };

            _db.StoredFiles.Add(stored);
            cancellationToken.ThrowIfCancellationRequested();
            await _db.SaveChangesAsync(cancellationToken);

            return new FileResponse(stored.Id, stored.FileName, stored.FilePath, stored.Size);
        }
        catch
        {
            // удаляем частично записанный файл при любой ошибке
            if (fileCreated && File.Exists(physicalPath))
            {
                try { File.Delete(physicalPath); } catch { }
            }
            throw;
        }
    }

    // находит файл, но только если он принадлежит этому пользователю
    public Task<StoredFile?> GetFileAsync(int userId, int fileId)
    {
        return _db.StoredFiles.FirstOrDefaultAsync(f => f.Id == fileId && f.UserId == userId);
    }

    // возвращает полный физический путь к файлу на диске
    public string GetPhysicalPath(StoredFile stored)
    {
        string relative = stored.FilePath.TrimStart('/').Replace('/', Path.DirectorySeparatorChar);
        return Path.Combine(_storageRoot, relative);
    }

    // удаляет файл с диска и из базы
    public async Task<bool> DeleteFileAsync(int userId, int fileId)
    {
        StoredFile? stored = await GetFileAsync(userId, fileId);
        if (stored is null)
            return false;

        string physicalPath = GetPhysicalPath(stored);

        _db.StoredFiles.Remove(stored);
        await _db.SaveChangesAsync();

        if (File.Exists(physicalPath))
        {
            try { File.Delete(physicalPath); } catch { }
        }

        return true;
    }

    // удаляет с диска файлы, которых нет в базе данных
    public async Task CleanupOrphanFilesAsync()
    {
        if (!Directory.Exists(_storageRoot))
            return;

        var dbPaths = await _db.StoredFiles.Select(f => f.FilePath).ToListAsync();
        var validRelativePaths = dbPaths
            .Select(p => p.TrimStart('/').Replace('/', Path.DirectorySeparatorChar))
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        foreach (string fullPath in Directory.GetFiles(_storageRoot, "*.enc", SearchOption.AllDirectories))
        {
            string relativePath = Path.GetRelativePath(_storageRoot, fullPath);
            if (!validRelativePaths.Contains(relativePath))
            {
                try { File.Delete(fullPath); } catch { }
            }
        }
    }
}
