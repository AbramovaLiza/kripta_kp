using System.Security.Cryptography;
using System.Text;
using Core.Algorithms;
using Core.Interfaces;
using Core.Modes;

namespace Client.Services;

public static class FileCryptoService
{
    // выбор алгоритма по номеру из меню: 1 — LOKI97, 2 — MacGuffin
    public static ISymmetricCipher CreateCipher(string algorithmChoice, byte[] key)
    {
        return algorithmChoice switch
        {
            "1" => new LOKI97(key),
            "2" => new MacGuffin(key),
            _ => throw new ArgumentException("Неизвестный алгоритм.")
        };
    }

    // ключ 128 бит из пароля: первые 16 байт SHA-256 от введённой строки
    public static byte[] DeriveKey(string password)
    {
        byte[] hash = SHA256.HashData(Encoding.UTF8.GetBytes(password));
        return hash[..16];
    }

    // шифрует содержимое файла выбранным алгоритмом в режиме CBC
    public static byte[] Encrypt(byte[] plain, string algorithmChoice, string password)
    {
        ISymmetricCipher cipher = CreateCipher(algorithmChoice, DeriveKey(password));
        return CbcMode.Encrypt(cipher, plain);
    }

    // расшифровывает содержимое файла; при неверном ключе бросает InvalidDataException
    public static byte[] Decrypt(byte[] encrypted, string algorithmChoice, string password)
    {
        ISymmetricCipher cipher = CreateCipher(algorithmChoice, DeriveKey(password));
        return CbcMode.Decrypt(cipher, encrypted);
    }
}
