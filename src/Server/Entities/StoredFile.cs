namespace Server.Entities;

public class StoredFile
{
    public int Id { get; set; }

    // владелец файла
    public int UserId { get; set; }

    // исходное имя файла
    public string FileName { get; set; } = string.Empty;

    // абсолютный путь к файлу в директории данных сервера
    public string FilePath { get; set; } = string.Empty;

    // размер файла в байтах
    public long Size { get; set; }
}
