using Microsoft.EntityFrameworkCore;
using Server.Data;

namespace Server.Services;

public class SessionCleanupService(IServiceScopeFactory scopeFactory, ILogger<SessionCleanupService> logger) : BackgroundService
{
    // интервал проверки истёкших сессий
    private static readonly TimeSpan CleanupInterval = TimeSpan.FromMinutes(30);

    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        using var timer = new PeriodicTimer(CleanupInterval);

        while (!stoppingToken.IsCancellationRequested)
        {
            try
            {
                await using var scope = scopeFactory.CreateAsyncScope();
                var db = scope.ServiceProvider.GetRequiredService<AppDbContext>();

                // удаляем все сессии, у которых истёк срок действия
                await db.Sessions
                    .Where(s => s.ExpiresAt <= DateTime.UtcNow)
                    .ExecuteDeleteAsync(stoppingToken);
            }
            catch (OperationCanceledException) when (stoppingToken.IsCancellationRequested)
            {
                break;
            }
            catch (Exception ex)
            {
                logger.LogError(ex, "Ошибка при очистке истёкших сессий");
            }

            if (!await timer.WaitForNextTickAsync(stoppingToken))
                break;
        }
    }
}
