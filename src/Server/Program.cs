using Microsoft.EntityFrameworkCore;
using Server.Data;
using Server.Endpoints;
using Server.Services;

var builder = WebApplication.CreateBuilder(args);

// подключаем PostgreSQL, строка подключения берётся из user-secrets
builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("Default")));

// регистрируем сервисы авторизации, работы с файлами и фоновую очистку сессий
builder.Services.AddSingleton<TokenService>();
builder.Services.AddScoped<AuthService>();
builder.Services.AddScoped<FileService>();
builder.Services.AddHostedService<SessionCleanupService>();

var app = builder.Build();

// при старте удаляем файлы-сироты, которых нет в базе данных
try
{
    await using var scope = app.Services.CreateAsyncScope();
    var fileService = scope.ServiceProvider.GetRequiredService<FileService>();
    await fileService.CleanupOrphanFilesAsync();
}
catch (Exception ex)
{
    app.Logger.LogError(ex, "Ошибка при очистке файлов-сирот");
}

// подключаем эндпоинты
AuthEndpoints.MapAuthEndpoints(app);
FileEndpoints.MapFileEndpoints(app);

app.Run();
