using Server.Services;

namespace Server.Endpoints;

public static class AuthorizationHelper
{
    // извлекает Bearer-токен из заголовка Authorization и возвращает id пользователя
    public static async Task<int?> GetAuthorizedUserIdAsync(HttpContext context, AuthService authService)
    {
        string? header = context.Request.Headers.Authorization;
        if (string.IsNullOrWhiteSpace(header) || !header.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase))
            return null;

        string token = header["Bearer ".Length..].Trim();
        if (string.IsNullOrEmpty(token))
            return null;

        return await authService.ValidateTokenAsync(token);
    }
}
