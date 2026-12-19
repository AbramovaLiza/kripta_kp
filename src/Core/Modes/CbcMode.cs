using System.Security.Cryptography;
using Core.Interfaces;
using Core.Paddings;

namespace Core.Modes;

public static class CbcMode
{
    // шифрование в режиме CBC: в начале результата лежит случайный IV
    public static byte[] Encrypt(ISymmetricCipher cipher, byte[] plain)
    {
        int blockSize = cipher.BlockSizeBytes;
        byte[] padded = Pkcs7.Pad(plain, blockSize);
        byte[] iv = RandomNumberGenerator.GetBytes(blockSize);

        byte[] result = new byte[blockSize + padded.Length];
        Buffer.BlockCopy(iv, 0, result, 0, blockSize);

        byte[] previous = iv;
        for (int offset = 0; offset < padded.Length; offset += blockSize)
        {
            // XOR с предыдущим зашифрованным блоком (или с IV для первого блока)
            byte[] block = new byte[blockSize];
            for (int i = 0; i < blockSize; i++)
                block[i] = (byte)(padded[offset + i] ^ previous[i]);

            byte[] encrypted = cipher.EncryptBlock(block);
            Buffer.BlockCopy(encrypted, 0, result, blockSize + offset, blockSize);
            previous = encrypted;
        }

        return result;
    }

    // дешифрование в режиме CBC: читаем IV из начала данных и убираем паддинг
    public static byte[] Decrypt(ISymmetricCipher cipher, byte[] data)
    {
        int blockSize = cipher.BlockSizeBytes;
        if (data.Length < 2 * blockSize || data.Length % blockSize != 0)
            throw new InvalidDataException("Некорректный размер зашифрованных данных.");

        byte[] previous = data[0..blockSize];
        byte[] plain = new byte[data.Length - blockSize];

        for (int offset = blockSize; offset < data.Length; offset += blockSize)
        {
            byte[] block = data[offset..(offset + blockSize)];
            byte[] decrypted = cipher.DecryptBlock(block);

            for (int i = 0; i < blockSize; i++)
                plain[offset - blockSize + i] = (byte)(decrypted[i] ^ previous[i]);

            previous = block;
        }

        return Pkcs7.Unpad(plain, blockSize);
    }
}
