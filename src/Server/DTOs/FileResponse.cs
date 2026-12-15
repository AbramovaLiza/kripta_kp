namespace Server.DTOs;

public record FileResponse(int Id, string FileName, string FilePath, long Size);
