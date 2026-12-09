using Microsoft.EntityFrameworkCore;
using Server.Data;
using Server.Endpoints;
using Server.Services;

var builder = WebApplication.CreateBuilder(args);

// подключаем PostgreSQL, строка подключения берётся из user-secrets
builder.Services.AddDbContext<AppDbContext>(options =>
    options.UseNpgsql(builder.Configuration.GetConnectionString("Default")));

// регистрируем сервисы авторизации
builder.Services.AddSingleton<TokenService>();
builder.Services.AddScoped<AuthService>();

var app = builder.Build();

// подключаем эндпоинты авторизации
AuthEndpoints.MapAuthEndpoints(app);

app.Run();
