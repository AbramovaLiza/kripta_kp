using Microsoft.EntityFrameworkCore;
using Server.Entities;

namespace Server.Data;

public class AppDbContext(DbContextOptions<AppDbContext> options) : DbContext(options)
{
    // таблица пользователей
    public DbSet<User> Users => Set<User>();

    // таблица активных сессий (токенов)
    public DbSet<Session> Sessions => Set<Session>();

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // логин должен быть уникальным и не длиннее 100 символов
        modelBuilder.Entity<User>().HasIndex(u => u.Login).IsUnique();
        modelBuilder.Entity<User>().Property(u => u.Login).IsRequired().HasMaxLength(100);
        modelBuilder.Entity<User>().Property(u => u.PasswordHash).IsRequired();
        modelBuilder.Entity<User>().Property(u => u.Salt).IsRequired();

        // сессия привязана к пользователю, хеш токена уникален
        modelBuilder.Entity<Session>().HasOne<User>().WithMany().HasForeignKey(s => s.UserId).OnDelete(DeleteBehavior.Cascade);
        modelBuilder.Entity<Session>().Property(s => s.TokenHash).IsRequired();
        modelBuilder.Entity<Session>().HasIndex(s => s.TokenHash).IsUnique();
    }
}
