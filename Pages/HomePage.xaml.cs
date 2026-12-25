using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Markup;
using Microsoft.UI.Xaml.Navigation;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Numerics;
using System.Runtime.Versioning;
using Windows.Storage;
using Windows.Storage.Pickers;
using WinRT.Interop;

namespace MontgomeryStairs.Pages
{
    public sealed partial class HomePage : Page
    {
        private List<string> _lastSteps = new List<string>();

        public HomePage()
        {
            InitializeComponent();
            this.NavigationCacheMode = NavigationCacheMode.Required;
        }

        protected override void OnNavigatedTo(NavigationEventArgs e)
        {
            base.OnNavigatedTo(e);
            RefreshUsersDropdowns();
        }

        private void RefreshUsersDropdowns()
        {
            var registry = KdcStorage.LoadRegistry();
            var users = registry.Users;

            // 1. Заполняем список выбора текущего пользователя («Кто я»)
            CurrentUserComboBox.ItemsSource = users;
            if (KdcStorage.CurrentUser != null)
            {
                var foundCurrent = users.FirstOrDefault(u => u.Id == KdcStorage.CurrentUser.Id);
                CurrentUserComboBox.SelectedItem = foundCurrent ?? users.FirstOrDefault();
            }

            // 2. Заполняем список получателей (показываем всех абонентов ЦРК)
            var previousReceiverId = (ReceiverComboBox.SelectedItem as KdcUser)?.Id;
            ReceiverComboBox.ItemsSource = users;
            if (users.Count > 0)
            {
                var foundReceiver = users.FirstOrDefault(u => u.Id == previousReceiverId);
                // По умолчанию предлагаем второго абонента (например, Боба), если текущий — Алиса
                ReceiverComboBox.SelectedItem = foundReceiver ?? (users.Count > 1 ? users[1] : users[0]);
            }

            UpdatePrivateKeyHeader();
        }

        private void CurrentUserComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (CurrentUserComboBox.SelectedItem is KdcUser selected)
            {
                KdcStorage.CurrentUser = selected;
                UpdatePrivateKeyHeader();
            }
        }

        private void UpdatePrivateKeyHeader()
        {
            if (KdcStorage.CurrentUser != null)
            {
                PrivateKeyBox.Header = $"Закрытый ключ для «{KdcStorage.CurrentUser.UserName}» (d)";
            }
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
            if (file == null) return;

            InputTextBox.Text = await FileIO.ReadTextAsync(file);
            await ShowDialogAsync("Загрузка завершена", $"Данные успешно загружены из файла «{file.Name}».");
        }

        private async void LoadKeyFile_Click(object sender, RoutedEventArgs e)
        {
            var picker = new FileOpenPicker();
            picker.SuggestedStartLocation = PickerLocationId.DocumentsLibrary;
            picker.FileTypeFilter.Add(".key");
            picker.FileTypeFilter.Add(".txt");

            var hwnd = WindowNative.GetWindowHandle(App.MainWindow);
            InitializeWithWindow.Initialize(picker, hwnd);

            StorageFile file = await picker.PickSingleFileAsync();
            if (file == null) return;

            PrivateKeyBox.Password = (await FileIO.ReadTextAsync(file)).Trim();
            await ShowDialogAsync("Ключ загружен", $"Закрытый ключ успешно загружен из файла «{file.Name}».");
        }

        private async void SaveToFile_Click(object sender, RoutedEventArgs e)
        {
            await SaveTextAsync(InputTextBox.Text, "input");
        }

        private async void SaveToFileOutputText_Click(object sender, RoutedEventArgs e)
        {
            await SaveTextAsync(OutputTextBox.Text, "result");
        }

        private async System.Threading.Tasks.Task SaveTextAsync(string text, string defaultName)
        {
            var savePicker = new FileSavePicker();
            savePicker.SuggestedStartLocation = PickerLocationId.DocumentsLibrary;
            savePicker.FileTypeChoices.Add("Текстовый документ", new List<string>() { ".txt" });
            savePicker.SuggestedFileName = defaultName;

            var hwnd = WindowNative.GetWindowHandle(App.MainWindow);
            InitializeWithWindow.Initialize(savePicker, hwnd);

            StorageFile file = await savePicker.PickSaveFileAsync();
            if (file == null) return;

            CachedFileManager.DeferUpdates(file);
            await FileIO.WriteTextAsync(file, text);
            await CachedFileManager.CompleteUpdatesAsync(file);

            await ShowDialogAsync("Сохранение завершено", $"Данные успешно сохранены в файл «{file.Name}».");
        }

        private async void StartEncrypt_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(InputTextBox.Text))
            {
                await ShowDialogAsync("Ошибка шифрования", "Введите или загрузите текст для шифрования.");
                return;
            }

            if (ReceiverComboBox.SelectedItem is not KdcUser receiver)
            {
                await ShowDialogAsync("Не выбран получатель", "Выберите получателя из списка Центра распределения ключей.");
                return;
            }

            try
            {
                ECPoint pubKey = receiver.ToECPoint();
                OutputTextBox.Text = EccElGamalCipher.EncryptText(InputTextBox.Text, receiver.UserName, pubKey, out _lastSteps);
                ShowStepsButton.Visibility = Visibility.Visible;
            }
            catch (Exception ex)
            {
                await ShowDialogAsync("Ошибка шифрования", ex.Message);
            }
        }

        private async void StartDecode_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(InputTextBox.Text))
            {
                await ShowDialogAsync("Ошибка дешифрования", "Введите или загрузите текст для дешифрования.");
                return;
            }

            if (string.IsNullOrWhiteSpace(PrivateKeyBox.Password))
            {
                string currentName = KdcStorage.CurrentUser?.UserName ?? "текущего пользователя";
                await ShowDialogAsync("Нет закрытого ключа", $"Загрузите файл закрытого ключа (.key) для «{currentName}» или вставьте ключ в поле.");
                return;
            }

            try
            {
                BigInteger privKey = KdcStorage.ParsePrivateKey(PrivateKeyBox.Password);
                OutputTextBox.Text = EccElGamalCipher.DecryptText(InputTextBox.Text, privKey, out _lastSteps);
                ShowStepsButton.Visibility = Visibility.Visible;
            }
            catch (FormatException)
            {
                await ShowDialogAsync("Неверный формат данных", "Введённый текст или закрытый ключ имеют некорректный формат.");
            }
            catch (Exception ex)
            {
                await ShowDialogAsync("Ошибка дешифрования", ex.Message);
            }
        }

        private async void ShowStepsButton_Click(object sender, RoutedEventArgs e)
        {
            if (_lastSteps == null || _lastSteps.Count == 0)
            {
                await ShowDialogAsync("Ошибка чтения шагов", "Сначала выполните шифрование или расшифрование текста.");
                return;
            }

            var listView = new ListView
            {
                ItemsSource = _lastSteps,
                Height = 520,
                Width = 880,
                SelectionMode = ListViewSelectionMode.None
            };

            string itemTemplateXaml =
                "<DataTemplate xmlns=\"http://schemas.microsoft.com/winfx/2006/xaml/presentation\">" +
                "  <Border Padding='0,6,0,6' BorderBrush='#33FFFFFF' BorderThickness='0,0,0,1'>" +
                "    <TextBlock Text='{Binding}' FontFamily='Consolas' FontSize='12' TextWrapping='Wrap' IsTextSelectionEnabled='True'/>" +
                "  </Border>" +
                "</DataTemplate>";

            listView.ItemTemplate = (DataTemplate)XamlReader.Load(itemTemplateXaml);

            var dialog = new ContentDialog
            {
                Title = "Пошаговый протокол криптопреобразования (ECC ElGamal)",
                Content = listView,
                PrimaryButtonText = "Копировать всё",
                CloseButtonText = "Закрыть",
                XamlRoot = this.XamlRoot
            };

            dialog.Resources["ContentDialogMaxWidth"] = 950.0;

            var result = await dialog.ShowAsync();
            if (result == ContentDialogResult.Primary)
            {
                var dataPackage = new Windows.ApplicationModel.DataTransfer.DataPackage();
                dataPackage.SetText(string.Join(Environment.NewLine, _lastSteps));
                Windows.ApplicationModel.DataTransfer.Clipboard.SetContent(dataPackage);
            }
        }

        private async System.Threading.Tasks.Task ShowDialogAsync(string title, string content)
        {
            var dialog = new ContentDialog
            {
                Title = title,
                Content = content,
                CloseButtonText = "ОК",
                XamlRoot = this.XamlRoot
            };
            await dialog.ShowAsync();
        }
    }
}
