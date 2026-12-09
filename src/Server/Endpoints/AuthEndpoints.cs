using Server.DTOs;
using Server.Services;

namespace Server.Endpoints;

public static class AuthEndpoints
{
    public static void MapAuthEndpoints(WebApplication app)
    {
        // регистрация пользователя
        app.MapPost("/api/register", async (RegisterRequest request, AuthService authService) =>
        {
            var (success, error) = await authService.RegisterAsync(request);
            if (!success)
            {
                if (error == "Пользователь с таким логином уже существует.")
                    return Results.Conflict(error);
                return Results.BadRequest(error);
            }

            return Results.Ok("Пользователь зарегистрирован.");
        });

        // вход пользователя и выдача токена
        app.MapPost("/api/login", async (LoginRequest request, AuthService authService) =>
        {
            var (response, error) = await authService.LoginAsync(request);
            if (response is null)
                return Results.Unauthorized();

            return Results.Ok(response);
        });
    }
}
