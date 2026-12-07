namespace Core.Interfaces;

public interface ISymmetricCipher
{
    // Размер блока в байтах (MacGuffin — 8, LOKI97 — 16)
    int BlockSizeBytes { get; }

    // Размер ключа в байтах (у обоих алгоритмов — 16 байт / 128 бит)
    int KeySizeBytes { get; }

    // Установка ключа и генерация раундовых подключей
    void SetKey(byte[] key);

    // Шифрование одного блока
    byte[] EncryptBlock(byte[] block);

    // Дешифрование одного блока
    byte[] DecryptBlock(byte[] block);
}
