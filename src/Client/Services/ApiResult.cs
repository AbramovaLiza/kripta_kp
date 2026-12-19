namespace Client.Services;

// результат запроса к серверу: успех/ошибка, понятное сообщение и данные
public record ApiResult<T>(bool Success, string Message, T? Data)
{
    public static ApiResult<T> Ok(T data) => new(true, "Готово.", data);

    public static ApiResult<T> Fail(string message) => new(false, message, default);
}
