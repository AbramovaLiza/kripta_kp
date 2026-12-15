using Microsoft.AspNetCore.Http.Features;
using Server.Services;

namespace Server.Endpoints;

public static class FileEndpoints
{
    public static void MapFileEndpoints(WebApplication app)
    {
        var files = app.MapGroup("/api/files");

        // список файлов пользователя
        files.MapGet("/", async (HttpContext context, AuthService authService, FileService fileService) =>
        {
            int? userId = await AuthorizationHelper.GetAuthorizedUserIdAsync(context, authService);
            if (userId is null)
                return Results.Unauthorized();

            return Results.Ok(await fileService.ListFilesAsync(userId.Value));
        });

        // загрузка нового файла потоком (application/octet-stream, имя в параметре fileName)
        files.MapPost("/", async (string? fileName, HttpContext context, AuthService authService, FileService fileService) =>
        {
            int? userId = await AuthorizationHelper.GetAuthorizedUserIdAsync(context, authService);
            if (userId is null)
                return Results.Unauthorized();

            if (!string.Equals(context.Request.ContentType, "application/octet-stream", StringComparison.OrdinalIgnoreCase))
                return Results.StatusCode(StatusCodes.Status415UnsupportedMediaType);

            if (string.IsNullOrWhiteSpace(fileName))
                return Results.BadRequest("Не указано имя файла.");

            // разрешаем загрузку больших файлов
            var bodySizeFeature = context.Features.Get<IHttpMaxRequestBodySizeFeature>();
            if (bodySizeFeature is { IsReadOnly: false })
                bodySizeFeature.MaxRequestBodySize = 50L * 1024 * 1024 * 1024;

            try
            {
                var result = await fileService.SaveFileAsync(userId.Value, fileName, context.Request.Body, context.RequestAborted);
                return Results.Created($"/api/files/{result.Id}", result);
            }
            catch (ArgumentException ex)
            {
                return Results.BadRequest(ex.Message);
            }
        });

        // скачивание файла по id
        files.MapGet("/{id:int}", async (int id, HttpContext context, AuthService authService, FileService fileService) =>
        {
            int? userId = await AuthorizationHelper.GetAuthorizedUserIdAsync(context, authService);
            if (userId is null)
                return Results.Unauthorized();

            var stored = await fileService.GetFileAsync(userId.Value, id);
            if (stored is null)
                return Results.NotFound("Файл не найден.");

            string physicalPath = fileService.GetPhysicalPath(stored);
            if (!File.Exists(physicalPath))
                return Results.NotFound("Файл отсутствует на диске.");

            return Results.File(physicalPath, "application/octet-stream", stored.FileName);
        });

        // удаление файла по id
        files.MapDelete("/{id:int}", async (int id, HttpContext context, AuthService authService, FileService fileService) =>
        {
            int? userId = await AuthorizationHelper.GetAuthorizedUserIdAsync(context, authService);
            if (userId is null)
                return Results.Unauthorized();

            bool deleted = await fileService.DeleteFileAsync(userId.Value, id);
            return deleted ? Results.NoContent() : Results.NotFound("Файл не найден.");
        });
    }
}
