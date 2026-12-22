using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using System;
using System.Runtime.Versioning;
using Windows.Storage;
using Windows.Storage.Pickers;
using Windows.UI.Popups;
using WinRT.Interop;

namespace MontgomeryStairs.Pages
{
    public sealed partial class HomePage : Page
    {
        public HomePage()
        {
            InitializeComponent();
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
            }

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
}
