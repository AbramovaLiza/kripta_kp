using Core.Interfaces;
using Core.Modes;
using Core.Paddings;

namespace Core;

public class SymmetricCipherContext(ISymmetricCipher cipher, EncryptionMode mode, PaddingMode padding)
{
    private readonly int _blockSize = cipher.BlockSizeBytes;

    // шифрует данные в выбранном режиме; iv обязателен для всех режимов, кроме ECB
    public byte[] Encrypt(byte[] plain, byte[]? iv = null)
    {
        if (mode != EncryptionMode.Ecb)
            ValidateIv(iv);

        return mode switch
        {
            EncryptionMode.Ecb => EncryptEcb(Padding.Pad(plain, _blockSize, padding)),
            EncryptionMode.Cbc => EncryptCbc(Padding.Pad(plain, _blockSize, padding), iv!),
            EncryptionMode.Cfb => EncryptCfb(plain, iv!),
            EncryptionMode.Ofb => TransformOfb(plain, iv!),
            EncryptionMode.Ctr => TransformCtr(plain, iv!),
            _ => throw new ArgumentOutOfRangeException(nameof(mode), "Неизвестный режим шифрования.")
        };
    }

    // расшифровывает данные в выбранном режиме
    public byte[] Decrypt(byte[] data, byte[]? iv = null)
    {
        if (mode != EncryptionMode.Ecb)
            ValidateIv(iv);

        return mode switch
        {
            EncryptionMode.Ecb => Padding.Unpad(DecryptEcb(data), _blockSize, padding),
            EncryptionMode.Cbc => Padding.Unpad(DecryptCbc(data, iv!), _blockSize, padding),
            EncryptionMode.Cfb => DecryptCfb(data, iv!),
            EncryptionMode.Ofb => TransformOfb(data, iv!),
            EncryptionMode.Ctr => TransformCtr(data, iv!),
            _ => throw new ArgumentOutOfRangeException(nameof(mode), "Неизвестный режим шифрования.")
        };
    }

    private byte[] EncryptEcb(byte[] padded)
    {
        byte[] result = new byte[padded.Length];
        for (int offset = 0; offset < padded.Length; offset += _blockSize)
        {
            byte[] encrypted = cipher.EncryptBlock(padded[offset..(offset + _blockSize)]);
            Buffer.BlockCopy(encrypted, 0, result, offset, _blockSize);
        }
        return result;
    }

    private byte[] DecryptEcb(byte[] data)
    {
        ValidateBlockAligned(data);
        byte[] result = new byte[data.Length];
        for (int offset = 0; offset < data.Length; offset += _blockSize)
        {
            byte[] decrypted = cipher.DecryptBlock(data[offset..(offset + _blockSize)]);
            Buffer.BlockCopy(decrypted, 0, result, offset, _blockSize);
        }
        return result;
    }

    private byte[] EncryptCbc(byte[] padded, byte[] iv)
    {
        byte[] result = new byte[padded.Length];
        byte[] previous = iv;

        for (int offset = 0; offset < padded.Length; offset += _blockSize)
        {
            byte[] block = new byte[_blockSize];
            for (int i = 0; i < _blockSize; i++)
                block[i] = (byte)(padded[offset + i] ^ previous[i]);

            byte[] encrypted = cipher.EncryptBlock(block);
            Buffer.BlockCopy(encrypted, 0, result, offset, _blockSize);
            previous = encrypted;
        }
        return result;
    }

    private byte[] DecryptCbc(byte[] data, byte[] iv)
    {
        ValidateBlockAligned(data);
        byte[] result = new byte[data.Length];
        byte[] previous = iv;

        for (int offset = 0; offset < data.Length; offset += _blockSize)
        {
            byte[] block = data[offset..(offset + _blockSize)];
            byte[] decrypted = cipher.DecryptBlock(block);

            for (int i = 0; i < _blockSize; i++)
                result[offset + i] = (byte)(decrypted[i] ^ previous[i]);

            previous = block;
        }
        return result;
    }

    // CFB: потоковый режим, шифруем предыдущий шифроблок и XOR-им с открытым текстом
    private byte[] EncryptCfb(byte[] plain, byte[] iv)
    {
        byte[] result = new byte[plain.Length];
        byte[] feedback = (byte[])iv.Clone();

        for (int offset = 0; offset < plain.Length; offset += _blockSize)
        {
            byte[] gamma = cipher.EncryptBlock(feedback);
            int chunk = Math.Min(_blockSize, plain.Length - offset);

            for (int i = 0; i < chunk; i++)
                result[offset + i] = (byte)(plain[offset + i] ^ gamma[i]);

            if (chunk == _blockSize)
                Buffer.BlockCopy(result, offset, feedback, 0, _blockSize);
        }
        return result;
    }

    private byte[] DecryptCfb(byte[] data, byte[] iv)
    {
        byte[] result = new byte[data.Length];
        byte[] feedback = (byte[])iv.Clone();

        for (int offset = 0; offset < data.Length; offset += _blockSize)
        {
            byte[] gamma = cipher.EncryptBlock(feedback);
            int chunk = Math.Min(_blockSize, data.Length - offset);

            for (int i = 0; i < chunk; i++)
                result[offset + i] = (byte)(data[offset + i] ^ gamma[i]);

            if (chunk == _blockSize)
                Buffer.BlockCopy(data, offset, feedback, 0, _blockSize);
        }
        return result;
    }

    // OFB: шифрование и дешифрование одинаковы (гамма строится независимо от текста)
    private byte[] TransformOfb(byte[] input, byte[] iv)
    {
        byte[] result = new byte[input.Length];
        byte[] state = (byte[])iv.Clone();

        for (int offset = 0; offset < input.Length; offset += _blockSize)
        {
            state = cipher.EncryptBlock(state);
            int chunk = Math.Min(_blockSize, input.Length - offset);

            for (int i = 0; i < chunk; i++)
                result[offset + i] = (byte)(input[offset + i] ^ state[i]);
        }
        return result;
    }

    // CTR: шифрование и дешифрование одинаковы (шифруем счётчик, начиная с iv)
    private byte[] TransformCtr(byte[] input, byte[] iv)
    {
        byte[] result = new byte[input.Length];
        byte[] counter = (byte[])iv.Clone();

        for (int offset = 0; offset < input.Length; offset += _blockSize)
        {
            byte[] gamma = cipher.EncryptBlock(counter);
            int chunk = Math.Min(_blockSize, input.Length - offset);

            for (int i = 0; i < chunk; i++)
                result[offset + i] = (byte)(input[offset + i] ^ gamma[i]);

            IncrementCounter(counter);
        }
        return result;
    }

    // увеличивает счётчик на 1 (big-endian)
    private static void IncrementCounter(byte[] counter)
    {
        for (int i = counter.Length - 1; i >= 0; i--)
        {
            if (++counter[i] != 0)
                break;
        }
    }

    private void ValidateIv(byte[]? iv)
    {
        if (iv is null || iv.Length != _blockSize)
            throw new ArgumentException($"Размер IV должен быть {_blockSize} байт.", nameof(iv));
    }

    private void ValidateBlockAligned(byte[] data)
    {
        if (data.Length == 0 || data.Length % _blockSize != 0)
            throw new InvalidDataException("Некорректный размер зашифрованных данных.");
    }
}
