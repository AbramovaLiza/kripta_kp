using Microsoft.EntityFrameworkCore;
using Server.Data;
using Server.DTOs;
using Server.Entities;

namespace Server.Services;

public class AuthService(AppDbContext db, TokenService tokenService)
{
    // срок жизни токена авторизации
    private static readonly TimeSpan TokenLifetime = TimeSpan.FromHours(12);

    // регистрация нового пользователя
    public async Task<(bool Success, string? Error)> RegisterAsync(RegisterRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Login) || string.IsNullOrWhiteSpace(request.Password))
            return (false, "Логин и пароль не могут быть пустыми.");

        if (request.Login.Length > 100)
            return (false, "Логин не может быть длиннее 100 символов.");

        bool exists = await db.Users.AnyAsync(u => u.Login == request.Login);
        if (exists)
            return (false, "Пользователь с таким логином уже существует.");

        var (hash, salt) = PasswordHasher.Hash(request.Password);
        db.Users.Add(new User
        {
            Login = request.Login,
            PasswordHash = hash,
            Salt = salt
        });
        await db.SaveChangesAsync();

        return (true, null);
    }

    // авторизация по логину и паролю с выдачей токена
    public async Task<(LoginResponse? Response, string? Error)> LoginAsync(LoginRequest request)
    {
        if (string.IsNullOrWhiteSpace(request.Login) || string.IsNullOrWhiteSpace(request.Password))
            return (null, "Логин и пароль не могут быть пустыми.");

        User? user = await db.Users.FirstOrDefaultAsync(u => u.Login == request.Login);
        if (user is null || !PasswordHasher.Verify(request.Password, user.PasswordHash, user.Salt))
            return (null, "Неверный логин или пароль.");

        string token = tokenService.GenerateToken();
        string tokenHash = tokenService.HashToken(token);
        DateTime expiresAt = DateTime.UtcNow.Add(TokenLifetime);

        db.Sessions.Add(new Session
        {
            UserId = user.Id,
            TokenHash = tokenHash,
            ExpiresAt = expiresAt
        });
        await db.SaveChangesAsync();

        return (new LoginResponse(token, expiresAt), null);
    }

    // проверка токена из заголовка и получение id пользователя
    public async Task<int?> ValidateTokenAsync(string token)
    {
        string tokenHash = tokenService.HashToken(token);
        Session? session = await db.Sessions.FirstOrDefaultAsync(s => s.TokenHash == tokenHash);

        if (session is null)
            return null;

        if (session.ExpiresAt <= DateTime.UtcNow)
        {
            db.Sessions.Remove(session);
            await db.SaveChangesAsync();
            return null;
        }

        return session.UserId;
    }
}
