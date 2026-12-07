using System.Buffers.Binary;
using Core.Interfaces;

namespace Core.Algorithms;

public class MacGuffin : ISymmetricCipher
{
    private const int Rounds = 32;

    // Индексы входных бит из слов a (0..1), b (2..3), c (4..5) для каждого из 8 S-блоков
    private static readonly int[,] InputBits =
    {
        { 2,  5,  6,  9,  11, 13 },
        { 1,  4,  7,  10, 8,  14 },
        { 3,  6,  8,  13, 0,  15 },
        { 12, 14, 1,  2,  4,  10 },
        { 0,  10, 3,  14, 6,  12 },
        { 7,  8,  12, 15, 1,  5  },
        { 9,  15, 5,  11, 2,  7  },
        { 11, 13, 0,  4,  3,  9  }
    };

    // 8 S-блоков MacGuffin: 6 бит на вход (0..63) -> 2 бита на выход (0..3)
    private static readonly byte[,] SBoxes =
    {
        {
            2, 0, 0, 3, 3, 1, 1, 0, 0, 2, 3, 0, 3, 3, 2, 1,
            1, 2, 2, 0, 0, 2, 2, 3, 1, 3, 3, 1, 0, 1, 1, 2,
            0, 3, 1, 2, 2, 2, 2, 0, 3, 0, 0, 3, 0, 1, 3, 1,
            3, 1, 2, 3, 3, 1, 1, 2, 1, 2, 2, 0, 1, 0, 0, 3
        },
        {
            3, 1, 1, 3, 2, 0, 2, 1, 0, 3, 3, 0, 1, 2, 0, 2,
            3, 2, 1, 0, 0, 1, 3, 2, 2, 0, 0, 3, 1, 3, 2, 1,
            0, 3, 2, 2, 1, 2, 3, 1, 2, 1, 0, 3, 3, 0, 1, 0,
            1, 3, 2, 0, 2, 1, 0, 2, 3, 0, 1, 1, 0, 2, 3, 3
        },
        {
            2, 3, 0, 1, 3, 0, 2, 3, 0, 1, 1, 0, 3, 0, 1, 2,
            1, 0, 3, 2, 2, 1, 1, 2, 3, 2, 0, 3, 0, 3, 2, 1,
            3, 1, 0, 2, 0, 3, 3, 0, 2, 0, 3, 3, 1, 2, 0, 1,
            3, 0, 1, 3, 0, 2, 2, 1, 1, 3, 2, 1, 2, 0, 1, 2
        },
        {
            1, 3, 3, 2, 2, 3, 1, 1, 0, 0, 0, 3, 3, 0, 2, 1,
            1, 0, 0, 1, 2, 0, 1, 2, 3, 1, 2, 2, 0, 2, 3, 3,
            2, 1, 0, 3, 3, 0, 0, 0, 2, 2, 3, 1, 1, 3, 3, 2,
            3, 3, 1, 0, 1, 1, 2, 3, 1, 2, 0, 1, 2, 0, 0, 2
        },
        {
            0, 2, 2, 3, 0, 0, 1, 2, 1, 0, 2, 1, 3, 3, 0, 1,
            2, 1, 1, 0, 1, 3, 3, 2, 3, 1, 0, 3, 2, 2, 3, 0,
            0, 3, 0, 2, 1, 2, 3, 1, 2, 1, 3, 2, 1, 0, 2, 3,
            3, 0, 3, 3, 2, 0, 1, 3, 0, 2, 1, 0, 0, 1, 2, 1
        },
        {
            2, 2, 1, 3, 2, 0, 3, 0, 3, 1, 0, 2, 0, 3, 2, 1,
            0, 0, 3, 1, 1, 3, 0, 2, 2, 0, 1, 3, 1, 1, 3, 2,
            3, 0, 2, 1, 3, 0, 1, 2, 0, 3, 2, 1, 2, 3, 1, 2,
            1, 3, 0, 2, 0, 1, 2, 1, 1, 0, 3, 0, 3, 2, 0, 3
        },
        {
            0, 3, 3, 0, 0, 3, 2, 1, 3, 0, 0, 3, 2, 1, 3, 2,
            1, 2, 2, 1, 3, 1, 1, 2, 1, 0, 2, 3, 0, 2, 1, 0,
            1, 0, 0, 3, 3, 3, 3, 2, 2, 1, 1, 0, 1, 2, 2, 1,
            2, 3, 3, 1, 0, 0, 2, 3, 0, 2, 1, 0, 3, 1, 0, 2
        },
        {
            3, 1, 0, 3, 2, 3, 0, 2, 0, 2, 3, 1, 3, 1, 1, 0,
            2, 2, 3, 1, 1, 0, 2, 3, 1, 0, 0, 2, 2, 3, 1, 0,
            1, 0, 3, 1, 0, 2, 1, 1, 3, 0, 2, 2, 2, 2, 0, 3,
            0, 3, 0, 2, 2, 3, 3, 0, 3, 1, 1, 1, 1, 0, 2, 3
        }
    };

    private ushort[,] _roundKeys = new ushort[Rounds, 3];
    private bool _keyInitialized;

    public int BlockSizeBytes => 8;
    public int KeySizeBytes => 16;

    public MacGuffin() { }

    public MacGuffin(byte[] key)
    {
        SetKey(key);
    }

    public void SetKey(byte[] key)
    {
        if (key is null)
            throw new ArgumentNullException(nameof(key));
        if (key.Length != KeySizeBytes)
            throw new ArgumentException($"Длина ключа MacGuffin должна быть {KeySizeBytes} байт.", nameof(key));

        _roundKeys = ExpandKey(key);
        _keyInitialized = true;
    }

    public byte[] EncryptBlock(byte[] block)
    {
        EnsureKeyInitialized();
        ValidateBlock(block);
        return EncryptCore(block, _roundKeys);
    }

    public byte[] DecryptBlock(byte[] block)
    {
        EnsureKeyInitialized();
        ValidateBlock(block);

        ushort left = BinaryPrimitives.ReadUInt16LittleEndian(block.AsSpan(0, 2));
        ushort a = BinaryPrimitives.ReadUInt16LittleEndian(block.AsSpan(2, 2));
        ushort b = BinaryPrimitives.ReadUInt16LittleEndian(block.AsSpan(4, 2));
        ushort c = BinaryPrimitives.ReadUInt16LittleEndian(block.AsSpan(6, 2));

        // Обратный ход сети Фейстеля
        for (int round = Rounds - 1; round >= 0; round--)
        {
            (left, a, b, c) = (c, left, a, b);
            left ^= RoundFunction(a, b, c, round, _roundKeys);
        }

        byte[] output = new byte[BlockSizeBytes];
        BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(0, 2), left);
        BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(2, 2), a);
        BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(4, 2), b);
        BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(6, 2), c);
        return output;
    }

    private static byte[] EncryptCore(ReadOnlySpan<byte> block, ushort[,] keys)
    {
        ushort left = BinaryPrimitives.ReadUInt16LittleEndian(block.Slice(0, 2));
        ushort a = BinaryPrimitives.ReadUInt16LittleEndian(block.Slice(2, 2));
        ushort b = BinaryPrimitives.ReadUInt16LittleEndian(block.Slice(4, 2));
        ushort c = BinaryPrimitives.ReadUInt16LittleEndian(block.Slice(6, 2));

        for (int round = 0; round < Rounds; round++)
        {
            left ^= RoundFunction(a, b, c, round, keys);
            (left, a, b, c) = (a, b, c, left);
        }

        byte[] output = new byte[8];
        BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(0, 2), left);
        BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(2, 2), a);
        BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(4, 2), b);
        BinaryPrimitives.WriteUInt16LittleEndian(output.AsSpan(6, 2), c);
        return output;
    }

    private static ushort RoundFunction(ushort a, ushort b, ushort c, int round, ushort[,] keys)
    {
        a ^= keys[round, 0];
        b ^= keys[round, 1];
        c ^= keys[round, 2];

        ushort result = 0;
        for (int s = 0; s < 8; s++)
        {
            int input =
                (((a >> InputBits[s, 0]) & 1) << 0) |
                (((a >> InputBits[s, 1]) & 1) << 1) |
                (((b >> InputBits[s, 2]) & 1) << 2) |
                (((b >> InputBits[s, 3]) & 1) << 3) |
                (((c >> InputBits[s, 4]) & 1) << 4) |
                (((c >> InputBits[s, 5]) & 1) << 5);

            byte sOut = SBoxes[s, input];
            result |= (ushort)((sOut & 0b11) << (s * 2));
        }

        return result;
    }

    // Развёртывание 128-битного ключа в 32x3 раундовых подключей
    private static ushort[,] ExpandKey(byte[] key)
    {
        var keys = new ushort[Rounds, 3];

        byte[] half = key[0..8];
        for (int i = 0; i < Rounds; i++)
        {
            half = EncryptCore(half, keys);
            keys[i, 0] = BinaryPrimitives.ReadUInt16LittleEndian(half.AsSpan(0, 2));
            keys[i, 1] = BinaryPrimitives.ReadUInt16LittleEndian(half.AsSpan(2, 2));
            keys[i, 2] = BinaryPrimitives.ReadUInt16LittleEndian(half.AsSpan(4, 2));
        }

        half = key[8..16];
        for (int i = 0; i < Rounds; i++)
        {
            half = EncryptCore(half, keys);
            keys[i, 0] ^= BinaryPrimitives.ReadUInt16LittleEndian(half.AsSpan(0, 2));
            keys[i, 1] ^= BinaryPrimitives.ReadUInt16LittleEndian(half.AsSpan(2, 2));
            keys[i, 2] ^= BinaryPrimitives.ReadUInt16LittleEndian(half.AsSpan(4, 2));
        }

        return keys;
    }

    private void EnsureKeyInitialized()
    {
        if (!_keyInitialized)
            throw new InvalidOperationException("Ключ не задан. Сначала вызовите SetKey.");
    }

    private void ValidateBlock(byte[] block)
    {
        if (block is null)
            throw new ArgumentNullException(nameof(block));
        if (block.Length != BlockSizeBytes)
            throw new ArgumentException($"Размер блока MacGuffin должен быть {BlockSizeBytes} байт.", nameof(block));
    }
}
