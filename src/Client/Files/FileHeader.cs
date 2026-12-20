using Core.Modes;
using Core.Paddings;

namespace Client.Files;

public enum CipherAlgorithm : byte
{
    Loki97 = 1,
    MacGuffin = 2
}

// заголовок зашифрованного файла: сигнатура, алгоритм, режим, набивка и IV
public record FileHeader(CipherAlgorithm Algorithm, EncryptionMode Mode, PaddingMode Padding, byte[] Iv)
{
    private static readonly byte[] Magic = [(byte)'C', (byte)'R', (byte)'Y', (byte)'P'];

    // сериализует заголовок в массив байт
    public byte[] ToBytes()
    {
        byte[] result = new byte[4 + 1 + 1 + 1 + 1 + Iv.Length];
        Buffer.BlockCopy(Magic, 0, result, 0, 4);
        result[4] = (byte)Algorithm;
        result[5] = (byte)Mode;
        result[6] = (byte)Padding;
        result[7] = (byte)Iv.Length;
        Buffer.BlockCopy(Iv, 0, result, 8, Iv.Length);
        return result;
    }

    // читает заголовок из начала файла и возвращает его вместе со смещением данных
    public static (FileHeader Header, int DataOffset) ReadFrom(byte[] fileBytes)
    {
        if (fileBytes.Length < 8)
            throw new InvalidDataException("Файл повреждён или не содержит заголовок.");

        for (int i = 0; i < 4; i++)
        {
            if (fileBytes[i] != Magic[i])
                throw new InvalidDataException("Неверная сигнатура зашифрованного файла.");
        }

        CipherAlgorithm algorithm = (CipherAlgorithm)fileBytes[4];
        EncryptionMode mode = (EncryptionMode)fileBytes[5];
        PaddingMode padding = (PaddingMode)fileBytes[6];
        int ivLength = fileBytes[7];

        if (!Enum.IsDefined(algorithm) || !Enum.IsDefined(mode) || !Enum.IsDefined(padding))
            throw new InvalidDataException("Некорректные параметры в заголовке файла.");

        if (fileBytes.Length < 8 + ivLength)
            throw new InvalidDataException("Файл обрезан: не хватает байт IV.");

        byte[] iv = fileBytes[8..(8 + ivLength)];
        return (new FileHeader(algorithm, mode, padding, iv), 8 + ivLength);
    }
}
