using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text.Json;
using Client.DTOs;

namespace Client.Services;

public class ApiService(HttpClient http)
{
    private static readonly JsonSerializerOptions JsonOptions = new() { PropertyNameCaseInsensitive = true };

    // регистрация пользователя
    public Task<ApiResult<bool>> RegisterAsync(string login, string password)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "api/register")
        {
            Content = JsonContent.Create(new RegisterRequest(login, password))
        };

        return ExecuteAsync(request, _ => Task.FromResult(true));
    }

    // вход: возвращает токен авторизации
    public Task<ApiResult<string>> LoginAsync(string login, string password)
    {
        var request = new HttpRequestMessage(HttpMethod.Post, "api/login")
        {
            Content = JsonContent.Create(new LoginRequest(login, password))
        };

        return ExecuteAsync(request, async response =>
        {
            var body = await response.Content.ReadFromJsonAsync<LoginResponse>(JsonOptions);
            return body?.Token ?? throw new InvalidOperationException("Сервер не вернул токен.");
        });
    }

    // список файлов текущего пользователя
    public Task<ApiResult<List<FileResponse>>> GetFilesAsync(string token)
    {
        var request = CreateRequest(HttpMethod.Get, "api/files", token);

        return ExecuteAsync(request, async response =>
            await response.Content.ReadFromJsonAsync<List<FileResponse>>(JsonOptions) ?? []);
    }

    // загрузка уже зашифрованных данных на сервер
    public Task<ApiResult<FileResponse>> UploadAsync(string token, string fileName, byte[] encryptedContent)
    {
        var request = CreateRequest(HttpMethod.Post, $"api/files?fileName={Uri.EscapeDataString(fileName)}", token);
        request.Content = new ByteArrayContent(encryptedContent);
        request.Content.Headers.ContentType = new MediaTypeHeaderValue("application/octet-stream");

        return ExecuteAsync(request, async response =>
            await response.Content.ReadFromJsonAsync<FileResponse>(JsonOptions)
            ?? throw new InvalidOperationException("Сервер не вернул информацию о файле."));
    }

    // скачивание файла (возвращается зашифрованное содержимое)
    public Task<ApiResult<byte[]>> DownloadAsync(string token, int fileId)
    {
        var request = CreateRequest(HttpMethod.Get, $"api/files/{fileId}", token);

        return ExecuteAsync(request, response => response.Content.ReadAsByteArrayAsync());
    }

    // удаление файла по id
    public Task<ApiResult<bool>> DeleteAsync(string token, int fileId)
    {
        var request = CreateRequest(HttpMethod.Delete, $"api/files/{fileId}", token);

        return ExecuteAsync(request, _ => Task.FromResult(true));
    }

    private static HttpRequestMessage CreateRequest(HttpMethod method, string url, string token)
    {
        var request = new HttpRequestMessage(method, url);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return request;
    }

    // отправляет запрос и превращает любые ошибки в понятное сообщение, исключения наружу не выходят
    private async Task<ApiResult<T>> ExecuteAsync<T>(HttpRequestMessage request, Func<HttpResponseMessage, Task<T>> readBody)
    {
        try
        {
            using HttpResponseMessage response = await http.SendAsync(request);

            if (response.IsSuccessStatusCode)
                return ApiResult<T>.Ok(await readBody(response));

            return ApiResult<T>.Fail(await ReadErrorAsync(response));
        }
        catch (HttpRequestException)
        {
            return ApiResult<T>.Fail("Не удалось подключиться к серверу. Проверь, что он запущен.");
        }
        catch (TaskCanceledException)
        {
            return ApiResult<T>.Fail("Сервер не ответил вовремя.");
        }
        catch (Exception ex)
        {
            return ApiResult<T>.Fail($"Непредвиденная ошибка: {ex.Message}");
        }
    }

    // достаёт текст ошибки из ответа сервера
    private static async Task<string> ReadErrorAsync(HttpResponseMessage response)
    {
        string text = (await response.Content.ReadAsStringAsync()).Trim().Trim('"');

        if (!string.IsNullOrWhiteSpace(text))
            return text;

        return response.StatusCode switch
        {
            HttpStatusCode.Unauthorized => "Неверный логин или пароль, либо токен истёк. Войдите заново.",
            HttpStatusCode.NotFound => "Файл не найден.",
            _ => $"Ошибка сервера: {(int)response.StatusCode}."
        };
    }
}
