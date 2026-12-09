namespace Server.Entities;

public class User
{
    // id заполняет база данных сама
    public int Id { get; set; }

    // уникальный логин пользователя
    public string Login { get; set; } = string.Empty;

    // хеш пароля 
    public string PasswordHash { get; set; } = string.Empty;

    // соль для проверки пароля при входе
    public string Salt { get; set; } = string.Empty;
}
