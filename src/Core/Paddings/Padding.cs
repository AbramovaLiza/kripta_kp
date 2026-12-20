namespace Core.Paddings;

public static class Padding
{
    // добавляет набивку выбранного типа до кратности размеру блока
    public static byte[] Pad(byte[] data, int blockSize, PaddingMode mode)
    {
        return mode switch
        {
            PaddingMode.None => data,
            PaddingMode.Pkcs7 => PadPkcs7(data, blockSize),
            PaddingMode.Iso7816 => PadIso7816(data, blockSize),
            _ => throw new ArgumentOutOfRangeException(nameof(mode), "Неизвестный режим набивки.")
        };
    }

    // убирает набивку и проверяет её корректность
    public static byte[] Unpad(byte[] data, int blockSize, PaddingMode mode)
    {
        return mode switch
        {
            PaddingMode.None => data,
            PaddingMode.Pkcs7 => UnpadPkcs7(data, blockSize),
            PaddingMode.Iso7816 => UnpadIso7816(data, blockSize),
            _ => throw new ArgumentOutOfRangeException(nameof(mode), "Неизвестный режим набивки.")
        };
    }

    // PKCS#7: дописываем N байт со значением N (от 1 до blockSize)
    private static byte[] PadPkcs7(byte[] data, int blockSize)
    {
        int padLength = blockSize - (data.Length % blockSize);
        byte[] result = new byte[data.Length + padLength];
        Buffer.BlockCopy(data, 0, result, 0, data.Length);

        for (int i = data.Length; i < result.Length; i++)
            result[i] = (byte)padLength;

        return result;
    }

    private static byte[] UnpadPkcs7(byte[] data, int blockSize)
    {
        if (data.Length == 0 || data.Length % blockSize != 0)
            throw new InvalidDataException("Некорректная длина данных.");

        int padLength = data[^1];
        if (padLength < 1 || padLength > blockSize)
            throw new InvalidDataException("Неверный ключ или повреждённые данные.");

        for (int i = data.Length - padLength; i < data.Length; i++)
        {
            if (data[i] != padLength)
                throw new InvalidDataException("Неверный ключ или повреждённые данные.");
        }

        return data[..^padLength];
    }

    // ISO/IEC 7816-4: дописываем байт 0x80, затем нули до кратности размеру блока
    private static byte[] PadIso7816(byte[] data, int blockSize)
    {
        int padLength = blockSize - (data.Length % blockSize);
        byte[] result = new byte[data.Length + padLength];
        Buffer.BlockCopy(data, 0, result, 0, data.Length);
        result[data.Length] = 0x80;
        return result;
    }

    private static byte[] UnpadIso7816(byte[] data, int blockSize)
    {
        if (data.Length == 0 || data.Length % blockSize != 0)
            throw new InvalidDataException("Некорректная длина данных.");

        int idx = data.Length - 1;
        int checkedBytes = 0;

        while (idx >= 0 && data[idx] == 0x00 && checkedBytes < blockSize)
        {
            idx--;
            checkedBytes++;
        }

        if (idx < 0 || data[idx] != 0x80 || checkedBytes >= blockSize)
            throw new InvalidDataException("Неверный ключ или повреждённые данные.");

        return data[..idx];
    }
}
