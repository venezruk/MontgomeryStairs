using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Numerics;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading.Tasks;
using Windows.Storage;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace MontgomeryStairs
{
    public class KdcRegistry
    {
        [JsonPropertyName("Curve")]
        public string Curve { get; set; } = "secp256k1";

        [JsonPropertyName("Users")]
        public List<KdcUser> Users { get; set; } = new();
    }

    public class KdcUser
    {
        [JsonPropertyName("Id")]
        public string Id { get; set; } = $"usr-{Guid.NewGuid().ToString("N")[..6]}";

        [JsonPropertyName("UserName")]
        public string UserName { get; set; } = "";

        [JsonPropertyName("PublicKeyX")]
        public string PublicKeyX { get; set; } = "";

        [JsonPropertyName("PublicKeyY")]
        public string PublicKeyY { get; set; } = "";

        [JsonPropertyName("CreatedAt")]
        public string CreatedAt { get; set; } = DateTime.Now.ToString("dd.MM.yyyy HH:mm");

        public ECPoint ToECPoint() => new ECPoint(
            BigInteger.Parse("00" + PublicKeyX, NumberStyles.HexNumber),
            BigInteger.Parse("00" + PublicKeyY, NumberStyles.HexNumber));

        public override string ToString() => UserName;
    }

    public static class KdcStorage
    {
        private static readonly string WorkingFilePath = Path.Combine(
            AppContext.BaseDirectory,
            "Assets",
            "users.json");

        private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };

        // Текущий выбранный пользователь («Кто я») в рамках сеанса приложения
        public static KdcUser? CurrentUser { get; set; }

        public static KdcRegistry LoadRegistry()
        {
            if (!File.Exists(WorkingFilePath))
            {
                var empty = new KdcRegistry();
                SaveRegistry(empty);
                return empty;
            }

            string json = File.ReadAllText(WorkingFilePath);
            var registry = JsonSerializer.Deserialize<KdcRegistry>(json, JsonOptions) ?? new KdcRegistry();

            if (CurrentUser == null && registry.Users.Count > 0)
                CurrentUser = registry.Users[0];

            return registry;
        }

        public static void SaveRegistry(KdcRegistry registry)
        {
            Directory.CreateDirectory(Path.GetDirectoryName(WorkingFilePath)!);
            File.WriteAllText(WorkingFilePath, JsonSerializer.Serialize(registry, JsonOptions));
        }

        public static async Task<(KdcUser? User, string? KeyFilePath)> RegisterNewUserAsync(string userName)
        {
            BigInteger d = EccElGamalCipher.GeneratePrivateScalar();
            ECPoint Q = EccElGamalCipher.ScalarMultiply(d, EccElGamalCipher.G);
            string privateKeyHex = d.ToString("X").PadLeft(64, '0');

            var savePicker = new FileSavePicker
            {
                SuggestedStartLocation = PickerLocationId.DocumentsLibrary,
                SuggestedFileName = $"{SanitizeFileName(userName)}_private"
            };
            savePicker.FileTypeChoices.Add("Файл закрытого ключа ECC", new List<string> { ".key" });

            var hwnd = WindowNative.GetWindowHandle(App.MainWindow);
            InitializeWithWindow.Initialize(savePicker, hwnd);

            StorageFile file = await savePicker.PickSaveFileAsync();
            if (file == null)
                return (null, null);

            await FileIO.WriteTextAsync(file, privateKeyHex);

            var user = new KdcUser
            {
                UserName = userName.Trim(),
                PublicKeyX = Q.X.ToString("X").PadLeft(64, '0'),
                PublicKeyY = Q.Y.ToString("X").PadLeft(64, '0'),
                CreatedAt = DateTime.Now.ToString("dd.MM.yyyy HH:mm")
            };

            var registry = LoadRegistry();
            registry.Users.Add(user);
            SaveRegistry(registry);

            // Автоматически переключаем активный профиль на только что созданного пользователя
            CurrentUser = user;

            return (user, file.Path);
        }

        public static BigInteger ParsePrivateKey(string hex)
        {
            return BigInteger.Parse("00" + hex.Trim(), NumberStyles.HexNumber);
        }

        private static string SanitizeFileName(string name)
        {
            foreach (char c in Path.GetInvalidFileNameChars())
                name = name.Replace(c, '_');
            return name.Trim();
        }
    }
}
