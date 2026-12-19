namespace Client.DTOs;

public record LoginResponse(string Token, DateTime ExpiresAt);
