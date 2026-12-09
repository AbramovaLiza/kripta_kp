namespace Server.DTOs;

public record LoginResponse(string Token, DateTime ExpiresAt);
