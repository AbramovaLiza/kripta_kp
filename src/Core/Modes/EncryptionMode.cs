namespace Core.Modes;

public enum EncryptionMode : byte
{
    Ecb = 1,
    Cbc = 2,
    Cfb = 3,
    Ofb = 4,
    Ctr = 5
}
