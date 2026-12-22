using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using System;
using System.Runtime.Versioning;
using System.Security.Cryptography.X509Certificates;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.UI.Popups;
using WinRT.Interop;
using Microsoft.UI.Xaml.Navigation;

namespace MontgomeryStairs.Pages
{
    public sealed partial class HomePage : Page
    {
        private List<string> _lastSteps = new List<string>();

        private readonly byte[] _privateKey;
        private readonly byte[] _publicKey;

        public HomePage()
        {
            InitializeComponent();

            this.NavigationCacheMode = NavigationCacheMode.Required;

            _privateKey = Curve25519Cipher.GeneratePrivateKey();
            _publicKey = Curve25519Cipher.GetPublicKey(_privateKey);
        }

        [SupportedOSPlatform("windows")]
        private async void OpenFile_Click(object sender, RoutedEventArgs e)
        {
            var picker = new FileOpenPicker();
            picker.SuggestedStartLocation = PickerLocationId.DocumentsLibrary;
            picker.FileTypeFilter.Add(".txt");

            var hwnd = WindowNative.GetWindowHandle(App.MainWindow);
            InitializeWithWindow.Initialize(picker, hwnd);

            StorageFile file = await picker.PickSingleFileAsync();
            if (file != null)
            {
                InputTextBox.Text = await FileIO.ReadTextAsync(file);
            }

            var dialog = new ContentDialog
            {
                Title = "Загрузка завершена",
                Content = $"Данные успешно загружены из файла «{file.Name}».",
                CloseButtonText = "ОК",
                XamlRoot = this.XamlRoot
            };

            await dialog.ShowAsync();
        }

        private async void SaveToFile_Click(object sender, RoutedEventArgs e)
        {
            var savePicker = new FileSavePicker();
            savePicker.SuggestedStartLocation = PickerLocationId.DocumentsLibrary;
            savePicker.FileTypeChoices.Add("Текстовый документ", new List<string>() { ".txt" });
            savePicker.SuggestedFileName = "result";
            var hwnd = WindowNative.GetWindowHandle(App.MainWindow);
            InitializeWithWindow.Initialize(savePicker, hwnd);
            StorageFile file = await savePicker.PickSaveFileAsync();
            if (file != null)
            {
                CachedFileManager.DeferUpdates(file);
                await FileIO.WriteTextAsync(file, InputTextBox.Text);
                await CachedFileManager.CompleteUpdatesAsync(file);

                var dialog = new ContentDialog
                {
                    Title = "Сохранение завершено",
                    Content = $"Данные успешно сохранены в файл «{file.Name}».",
                    CloseButtonText = "ОК",
                    XamlRoot = this.XamlRoot
                };

                await dialog.ShowAsync();
            }
        }

        private async void StartEncrypt_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(InputTextBox.Text))
            {
                var dialog = new ContentDialog
                {
                    Title = "Ошибка шифрования",
                    Content = "Введите или загрузите текст для шифрования.",
                    CloseButtonText = "ОК",
                    XamlRoot = this.XamlRoot
                };

                await dialog.ShowAsync();

                return;
            }

            try
            {
                OutputTextBox.Text = Curve25519Cipher.EncryptText(InputTextBox.Text, _publicKey, out _lastSteps);
                ShowStepsButton.Visibility = Visibility.Visible;
            }
            catch (Exception ex)
            {
                var dialog = new ContentDialog
                {
                    Title = "Ошибка шифрования",
                    Content = $"{ex.Message}",
                    CloseButtonText = "ОК",
                    XamlRoot = this.XamlRoot
                };

                await dialog.ShowAsync();
            }
        }

        private async void StartDecode_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(InputTextBox.Text))
            {
                var dialog = new ContentDialog
                {
                    Title = "Ошибка дешифрования",
                    Content = "Введите или загрузите текст для дешифрования.",
                    CloseButtonText = "ОК",
                    XamlRoot = this.XamlRoot
                };

                await dialog.ShowAsync();
                return;
            }

            try
            {
                OutputTextBox.Text = Curve25519Cipher.DecryptText(InputTextBox.Text.Trim(), _privateKey, out _lastSteps);
                ShowStepsButton.Visibility = Visibility.Visible;
            }
            catch (FormatException)
            {
                var dialog = new ContentDialog
                {
                    Title = "Неверный формат данных",
                    Content = "Введенный текст не является зашифрованным сообщением (ожидается корректная строка в формате Base64).",
                    CloseButtonText = "ОК",
                    XamlRoot = this.XamlRoot
                };

                await dialog.ShowAsync();
            }
            catch (System.Security.Cryptography.CryptographicException)
            {
                var dialog = new ContentDialog
                {
                    Title = "Ошибка дешифрования",
                    Content = "Не удалось расшифровать сообщение: данные повреждены или не совпадает ключ расшифрования.",
                    CloseButtonText = "ОК",
                    XamlRoot = this.XamlRoot
                };

                await dialog.ShowAsync();
            }
            catch (Exception ex)
            {
                var dialog = new ContentDialog
                {
                    Title = "Ошибка дешифрования",
                    Content = ex.Message,
                    CloseButtonText = "ОК",
                    XamlRoot = this.XamlRoot
                };

                await dialog.ShowAsync();
            }
        }

        private async void SaveToFileOutputText_Click(object sender, RoutedEventArgs e)
        {
            var savePicker = new FileSavePicker();
            savePicker.SuggestedStartLocation = PickerLocationId.DocumentsLibrary;
            savePicker.FileTypeChoices.Add("Текстовый документ", new List<string>() { ".txt" });
            savePicker.SuggestedFileName = "result";
            var hwnd = WindowNative.GetWindowHandle(App.MainWindow);
            InitializeWithWindow.Initialize(savePicker, hwnd);
            StorageFile file = await savePicker.PickSaveFileAsync();
            if (file != null)
            {
                CachedFileManager.DeferUpdates(file);
                await FileIO.WriteTextAsync(file, OutputTextBox.Text);
                await CachedFileManager.CompleteUpdatesAsync(file);

                var dialog = new ContentDialog
                {
                    Title = "Сохранение завершено",
                    Content = $"Данные успешно сохранены в файл «{file.Name}».",
                    CloseButtonText = "ОК",
                    XamlRoot = this.XamlRoot
                };

                await dialog.ShowAsync();
            } 
        }

        private async void ShowStepsButton_Click(object sender, RoutedEventArgs e)
        {
            var dialog = new ContentDialog();

            if (_lastSteps == null || _lastSteps.Count == 0)
            {
                dialog = new ContentDialog
                {
                    Title = "Ошибка чтения шагов",
                    Content = "Сначала выполните шифрование или расшифрование текста.",
                    CloseButtonText = "ОК",
                    XamlRoot = this.XamlRoot
                };

                await dialog.ShowAsync();

                return;
            }

            // ListView с DataTemplate автоматически виртуализирует сотни строк без лагов
            var listView = new ListView
            {
                ItemsSource = _lastSteps,
                Height = 520,
                SelectionMode = ListViewSelectionMode.None
            };

            // Шаблон строки с моноширинным шрифтом и разрешением выделять текст мышкой
            

            dialog = new ContentDialog
            {
                Title = "Пошаговый протокол криптопреобразования (Curve25519)",
                Content = listView,
                PrimaryButtonText = "Копировать всё",
                CloseButtonText = "Закрыть",
                XamlRoot = this.XamlRoot
            };

            // Растягиваем окно пошире, чтобы 256-битные числа помещались в одну строку
            dialog.Resources["ContentDialogMaxWidth"] = 950.0;
            listView.Width = 880;

            var result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary)
            {
                var dataPackage = new Windows.ApplicationModel.DataTransfer.DataPackage();
                dataPackage.SetText(string.Join(Environment.NewLine, _lastSteps));
                Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(dataPackage);
            }
        }
    }
}
