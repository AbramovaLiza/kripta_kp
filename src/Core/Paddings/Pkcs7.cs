namespace Core.Paddings;

public static class Pkcs7
{
    // добавляет паддинг PKCS#7, чтобы длина данных стала кратна размеру блока
    public static byte[] Pad(byte[] data, int blockSize)
    {
        int padLength = blockSize - (data.Length % blockSize);
        byte[] result = new byte[data.Length + padLength];
        Buffer.BlockCopy(data, 0, result, 0, data.Length);

        for (int i = data.Length; i < result.Length; i++)
            result[i] = (byte)padLength;

        return result;
    }

    // убирает паддинг PKCS#7 и проверяет, что он корректный
    public static byte[] Unpad(byte[] data, int blockSize)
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
}
