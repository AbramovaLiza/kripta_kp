using System.Security.Cryptography;
using System.Text;

namespace Server.Services;

public class TokenService
{
    // генерирует случайный токен из 32 байт
    public string GenerateToken()
    {
        byte[] bytes = RandomNumberGenerator.GetBytes(32);
        return Convert.ToBase64String(bytes);
    }

    // хеширует токен через SHA-256 для безопасного хранения в базе
    public string HashToken(string token)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(token));
        return Convert.ToHexString(hash);
    }
}
