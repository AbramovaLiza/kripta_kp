using Client.Files;
using Client.Services;
using Core.Modes;
using Core.Paddings;

var http = new HttpClient { BaseAddress = new Uri("http://localhost:5270/"), Timeout = TimeSpan.FromMinutes(5) };
var api = new ApiService(http);

// токен и логин текущей сессии (только в памяти, после выхода не сохраняются)
string? token = null;
string? currentLogin = null;

while (true)
{
    Console.WriteLine();
    Console.WriteLine("=== Криптохранилище ===");
    Console.WriteLine(token is null ? "Вы не вошли в систему." : $"Вход выполнен: {currentLogin}");
    Console.WriteLine("1 — регистрация");
    Console.WriteLine("2 — вход");
    Console.WriteLine("3 — список моих файлов");
    Console.WriteLine("4 — загрузить файл на сервер (шифруется у вас)");
    Console.WriteLine("5 — скачать файл с сервера (расшифровывается у вас)");
    Console.WriteLine("6 — удалить файл с сервера");
    Console.WriteLine("0 — выход");
    Console.Write("Выбор: ");

    // конец ввода (null) или пункт 0 — выход из программы
    string? rawChoice = Console.ReadLine();
    if (rawChoice is null)
        break;

    string choice = rawChoice.Trim();
    if (choice == "0")
        break;

    try
    {
        switch (choice)
        {
            case "1": await RegisterAsync(); break;
            case "2": await LoginAsync(); break;
            case "3": await ListFilesAsync(); break;
            case "4": await UploadFileAsync(); break;
            case "5": await DownloadFileAsync(); break;
            case "6": await DeleteFileAsync(); break;
            default: Console.WriteLine("Нет такого пункта меню."); break;
        }
    }
    catch (Exception ex)
    {
        // любая неожиданная ошибка не должна обрушить клиент
        Console.WriteLine($"Ошибка: {ex.Message}");
    }
}

Console.WriteLine("До встречи!");

// чтение строки с обрезкой пробелов по краям
string Ask(string prompt)
{
    Console.Write(prompt);
    return (Console.ReadLine() ?? "").Trim();
}

// чтение строки без обрезки (для пароля и ключа)
string Read(string prompt)
{
    Console.Write(prompt);
    return Console.ReadLine() ?? "";
}

bool RequireLogin()
{
    if (token is not null)
        return true;

    Console.WriteLine("Сначала войдите в систему (пункт 2).");
    return false;
}

CipherAlgorithm? AskAlgorithm()
{
    Console.WriteLine("Алгоритм шифрования: 1 — LOKI97, 2 — MacGuffin");
    return Ask("Выбор (1/2): ") switch
    {
        "1" => CipherAlgorithm.Loki97,
        "2" => CipherAlgorithm.MacGuffin,
        _ => null
    };
}

EncryptionMode? AskEncryptionMode()
{
    Console.WriteLine("Режим шифрования: 1 — ECB, 2 — CBC, 3 — CFB, 4 — OFB, 5 — CTR");
    return Ask("Выбор (1–5): ") switch
    {
        "1" => EncryptionMode.Ecb,
        "2" => EncryptionMode.Cbc,
        "3" => EncryptionMode.Cfb,
        "4" => EncryptionMode.Ofb,
        "5" => EncryptionMode.Ctr,
        _ => null
    };
}

PaddingMode? AskPaddingMode(EncryptionMode mode)
{
    // для потоковых режимов набивка не требуется
    if (mode is EncryptionMode.Cfb or EncryptionMode.Ofb or EncryptionMode.Ctr)
        return PaddingMode.None;

    Console.WriteLine("Режим набивки: 1 — PKCS#7, 2 — ISO/IEC 7816-4");
    return Ask("Выбор (1/2): ") switch
    {
        "1" => PaddingMode.Pkcs7,
        "2" => PaddingMode.Iso7816,
        _ => null
    };
}

async Task RegisterAsync()
{
    string login = Ask("Логин: ");
    string password = Read("Пароль: ");

    if (login.Length == 0 || password.Length == 0)
    {
        Console.WriteLine("Логин и пароль не могут быть пустыми.");
        return;
    }

    var result = await api.RegisterAsync(login, password);
    Console.WriteLine(result.Success
        ? "Регистрация прошла успешно. Теперь войдите (пункт 2)."
        : result.Message);
}

async Task LoginAsync()
{
    string login = Ask("Логин: ");
    string password = Read("Пароль: ");

    var result = await api.LoginAsync(login, password);
    if (result.Success)
    {
        token = result.Data;
        currentLogin = login;
        Console.WriteLine("Вход выполнен.");
    }
    else
    {
        Console.WriteLine(result.Message);
    }
}

async Task ListFilesAsync()
{
    if (!RequireLogin())
        return;

    var result = await api.GetFilesAsync(token!);
    if (!result.Success)
    {
        Console.WriteLine(result.Message);
        return;
    }

    if (result.Data is null || result.Data.Count == 0)
    {
        Console.WriteLine("Файлов пока нет.");
        return;
    }

    Console.WriteLine("ID | Имя файла | Размер (байт) | Путь на сервере");
    foreach (var file in result.Data)
        Console.WriteLine($"{file.Id} | {file.FileName} | {file.Size} | {file.FilePath}");
}

async Task UploadFileAsync()
{
    if (!RequireLogin())
        return;

    // Trim('"') нужен, если путь скопирован через «Копировать как путь»
    string path = Ask("Путь к файлу: ").Trim('"');
    if (!File.Exists(path))
    {
        Console.WriteLine("Файл не найден по указанному пути.");
        return;
    }

    CipherAlgorithm? algorithm = AskAlgorithm();
    if (algorithm is null)
    {
        Console.WriteLine("Нужно выбрать 1 или 2.");
        return;
    }

    EncryptionMode? mode = AskEncryptionMode();
    if (mode is null)
    {
        Console.WriteLine("Нужно выбрать режим от 1 до 5.");
        return;
    }

    PaddingMode? padding = AskPaddingMode(mode.Value);
    if (padding is null)
    {
        Console.WriteLine("Нужно выбрать 1 или 2.");
        return;
    }

    string key = Read("Ключ шифрования (запомни его, без него файл не расшифровать): ");
    if (key.Length == 0)
    {
        Console.WriteLine("Ключ не может быть пустым.");
        return;
    }

    byte[] plain = await File.ReadAllBytesAsync(path);
    byte[] encrypted = FileCryptoService.Encrypt(plain, algorithm.Value, mode.Value, padding.Value, key);

    var result = await api.UploadAsync(token!, Path.GetFileName(path), encrypted);
    Console.WriteLine(result.Success
        ? $"Файл зашифрован ({algorithm}, {mode}, {padding}) и загружен. ID на сервере: {result.Data!.Id}"
        : result.Message);
}

async Task DownloadFileAsync()
{
    if (!RequireLogin())
        return;

    if (!int.TryParse(Ask("ID файла: "), out int fileId))
    {
        Console.WriteLine("ID должен быть числом.");
        return;
    }

    string key = Read("Ключ, которым файл шифровали: ");

    var download = await api.DownloadAsync(token!, fileId);
    if (!download.Success)
    {
        Console.WriteLine(download.Message);
        return;
    }

    byte[] decrypted;
    FileHeader header;
    try
    {
        (decrypted, header) = FileCryptoService.Decrypt(download.Data!, key);
    }
    catch (InvalidDataException ex)
    {
        Console.WriteLine($"Не удалось расшифровать: {ex.Message}");
        return;
    }

    string target = Ask($"Куда сохранить (путь с именем, Enter — file_{fileId}.bin): ");
    if (target.Length == 0)
        target = $"file_{fileId}.bin";

    await File.WriteAllBytesAsync(target, decrypted);
    Console.WriteLine($"Файл расшифрован ({header.Algorithm}, {header.Mode}, {header.Padding}) и сохранён: {Path.GetFullPath(target)}");
}

async Task DeleteFileAsync()
{
    if (!RequireLogin())
        return;

    if (!int.TryParse(Ask("ID файла для удаления: "), out int fileId))
    {
        Console.WriteLine("ID должен быть числом.");
        return;
    }

    var result = await api.DeleteAsync(token!, fileId);
    Console.WriteLine(result.Success ? "Файл удалён." : result.Message);
}
