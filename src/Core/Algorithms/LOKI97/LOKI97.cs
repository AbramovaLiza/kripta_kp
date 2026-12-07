using System.Buffers.Binary;
using Core.Interfaces;

namespace Core.Algorithms;

public class LOKI97 : ISymmetricCipher
{
    private const int Rounds = 16;
    private const int SubkeyCount = Rounds * 3;
    private const ulong Delta = 0x9E3779B97F4A7C15UL;

    // неприводимые полиномы для полей gf(2^13) и gf(2^11)
    private const int S1Gen = 0x2911;
    private const int S2Gen = 0x0AA7;
    private const int S1Size = 0x2000; // 2^13 = 8192
    private const int S2Size = 0x0800; // 2^11 = 2048

    private static readonly byte[] S1 = new byte[S1Size];
    private static readonly byte[] S2 = new byte[S2Size];
    private static readonly ulong[] P = new ulong[256];

    private ulong[] _subkeys = new ulong[SubkeyCount];
    private bool _keyInitialized;

    public int BlockSizeBytes => 16;
    public int KeySizeBytes => 16;

    // предвычисление s-блоков s1, s2 и таблицы перестановки p
    static LOKI97()
    {
        for (int i = 0; i < S1Size; i++)
        {
            int b = i ^ 0x1FFF;
            S1[i] = (byte)(Exp3(b, S1Gen, S1Size) & 0xFF);
        }

        for (int i = 0; i < S2Size; i++)
        {
            int b = i ^ 0x07FF;
            S2[i] = (byte)(Exp3(b, S2Gen, S2Size) & 0xFF);
        }

        for (int i = 0; i < 256; i++)
        {
            ulong pVal = 0;
            for (int bit = 0; bit < 8; bit++)
            {
                if (((i >> bit) & 1) != 0)
                    pVal |= 1UL << (bit * 8);
            }
            P[i] = pVal;
        }
    }

    public LOKI97() { }

    public LOKI97(byte[] key)
    {
        SetKey(key);
    }

    public void SetKey(byte[] key)
    {
        if (key is null)
            throw new ArgumentNullException(nameof(key));
        if (key.Length != 16 && key.Length != 24 && key.Length != 32)
            throw new ArgumentException("Длина ключа LOKI97 должна быть 16, 24 или 32 байта.", nameof(key));

        _subkeys = ExpandKey(key);
        _keyInitialized = true;
    }

    public byte[] EncryptBlock(byte[] block)
    {
        EnsureKeyInitialized();
        ValidateBlock(block);

        ulong left = BinaryPrimitives.ReadUInt64BigEndian(block.AsSpan(0, 8));
        ulong right = BinaryPrimitives.ReadUInt64BigEndian(block.AsSpan(8, 8));

        // 16 раундов сбалансированной сети Фейстеля (3 подключа на раунд)
        for (int r = 0; r < Rounds; r++)
        {
            ulong nR = right + _subkeys[3 * r];
            ulong fVal = F(nR, _subkeys[3 * r + 1]);
            ulong nextR = left ^ fVal;
            ulong nextL = nR + _subkeys[3 * r + 2];

            left = nextL;
            right = nextR;
        }

        byte[] output = new byte[BlockSizeBytes];
        BinaryPrimitives.WriteUInt64BigEndian(output.AsSpan(0, 8), right);
        BinaryPrimitives.WriteUInt64BigEndian(output.AsSpan(8, 8), left);
        return output;
    }

    public byte[] DecryptBlock(byte[] block)
    {
        EnsureKeyInitialized();
        ValidateBlock(block);

        ulong left = BinaryPrimitives.ReadUInt64BigEndian(block.AsSpan(0, 8));
        ulong right = BinaryPrimitives.ReadUInt64BigEndian(block.AsSpan(8, 8));

        // обратный ход, раунды 15 - 0, сложение - вычитание
        for (int r = Rounds - 1; r >= 0; r--)
        {
            ulong nR = right - _subkeys[3 * r + 2];
            ulong fVal = F(nR, _subkeys[3 * r + 1]);
            ulong nextR = left ^ fVal;
            ulong nextL = nR - _subkeys[3 * r];

            left = nextL;
            right = nextR;
        }

        byte[] output = new byte[BlockSizeBytes];
        BinaryPrimitives.WriteUInt64BigEndian(output.AsSpan(0, 8), right);
        BinaryPrimitives.WriteUInt64BigEndian(output.AsSpan(8, 8), left);
        return output;
    }

    // развёртывание ключа в 48 подключей по 64 бита
    private static ulong[] ExpandKey(byte[] key)
    {
        ulong k4 = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(0, 8));
        ulong k3 = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(8, 8));
        ulong k2, k1;

        if (key.Length == 16)
        {
            k2 = F(k3, k4);
            k1 = F(k4, k3);
        }
        else if (key.Length == 24)
        {
            k2 = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(16, 8));
            k1 = F(k4, k3);
        }
        else
        {
            k2 = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(16, 8));
            k1 = BinaryPrimitives.ReadUInt64BigEndian(key.AsSpan(24, 8));
        }

        ulong[] sk = new ulong[SubkeyCount];
        ulong deltan = Delta;

        for (int i = 0; i < SubkeyCount; i++)
        {
            ulong fOut = F(k1 + k3 + deltan, k2);
            sk[i] = k4 ^ fOut;
            k4 = k3;
            k3 = k2;
            k2 = k1;
            k1 = sk[i];
            deltan += Delta;
        }

        return sk;
    }

    // раундовая функция F(A, B) = Sb(P(Sa(E(KP(A, B)))), B)
    private static ulong F(ulong a, ulong b)
    {
        // ключевая перестановка KP(A, B) по младшим 32 битам B
        ulong mask = b & 0xFFFFFFFFUL;
        ulong aL = a >> 32;
        ulong aR = a & 0xFFFFFFFFUL;
        ulong diff = (aL ^ aR) & mask;
        ulong d = ((aL ^ diff) << 32) | (aR ^ diff);

        // расширение E(d), первый слой S-блоков Sa и перестановка P
        ulong e =
            (P[S1[(int)(((d >> 56) & 0xFF) | ((d & 0x1F) << 8))]] << 7) |
            (P[S2[(int)((d >> 53) & 0x7FF)]] << 6) |
            (P[S1[(int)((d >> 40) & 0x1FFF)]] << 5) |
            (P[S2[(int)((d >> 32) & 0x7FF)]] << 4) |
            (P[S2[(int)((d >> 21) & 0x7FF)]] << 3) |
            (P[S1[(int)((d >> 8) & 0x1FFF)]] << 2) |
            (P[S2[(int)(d & 0x7FF)]] << 1) |
            P[S1[(int)(((d >> 56) & 0x1F) | ((d & 0xFF) << 5))]];

        // второй слой S-блоков Sb с использованием старших 32 бит B
        ulong f =
            ((ulong)S2[(int)(((e >> 56) & 0xFF) | (((b >> 61) & 0x07) << 8))] << 56) |
            ((ulong)S2[(int)(((e >> 48) & 0xFF) | (((b >> 58) & 0x07) << 8))] << 48) |
            ((ulong)S1[(int)(((e >> 40) & 0xFF) | (((b >> 53) & 0x1F) << 8))] << 40) |
            ((ulong)S1[(int)(((e >> 32) & 0xFF) | (((b >> 48) & 0x1F) << 8))] << 32) |
            ((ulong)S2[(int)(((e >> 24) & 0xFF) | (((b >> 45) & 0x07) << 8))] << 24) |
            ((ulong)S2[(int)(((e >> 16) & 0xFF) | (((b >> 42) & 0x07) << 8))] << 16) |
            ((ulong)S1[(int)(((e >> 8) & 0xFF) | (((b >> 37) & 0x1F) << 8))] << 8) |
            S1[(int)((e & 0xFF) | (((b >> 32) & 0x1F) << 8))];

        return f;
    }

    // возведение в куб в поле gf(2^n) по модулю полинома gen
    private static int Exp3(int b, int gen, int size)
    {
        if (b == 0) return 0;
        int b2 = Mult(b, b, gen, size);
        return Mult(b2, b, gen, size);
    }

    // умножение в поле gf(2^n) по модулю полинома gen
    private static int Mult(int a, int b, int gen, int size)
    {
        int product = 0;
        while (b != 0)
        {
            if ((b & 1) != 0)
                product ^= a;
            a <<= 1;
            if (a >= size)
                a ^= gen;
            b >>= 1;
        }
        return product;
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
            throw new ArgumentException($"Размер блока LOKI97 должен быть {BlockSizeBytes} байт.", nameof(block));
    }
}
