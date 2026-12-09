using System.Security.Cryptography;

namespace Server.Services;

public static class PasswordHasher
{
    // размер соли в байтах
    private const int SaltSize = 16;

    // размер хеша в байтах
    private const int HashSize = 32;

    // количество итераций PBKDF2
    private const int Iterations = 600_000;

    // создаёт хеш и соль для нового пароля
    public static (string Hash, string Salt) Hash(string password)
    {
        byte[] salt = RandomNumberGenerator.GetBytes(SaltSize);
        byte[] hash = Rfc2898DeriveBytes.Pbkdf2(password, salt, Iterations, HashAlgorithmName.SHA256, HashSize);
        return (Convert.ToBase64String(hash), Convert.ToBase64String(salt));
    }

    // проверяет пароль при входе: считает хеш с той же солью и сравнивает
    public static bool Verify(string password, string hash, string salt)
    {
        byte[] saltBytes = Convert.FromBase64String(salt);
        byte[] expected = Convert.FromBase64String(hash);
        byte[] actual = Rfc2898DeriveBytes.Pbkdf2(password, saltBytes, Iterations, HashAlgorithmName.SHA256, HashSize);
        return CryptographicOperations.FixedTimeEquals(actual, expected);
    }
}
