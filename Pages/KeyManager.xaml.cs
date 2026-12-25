using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;
using System;
using System.Linq;

namespace MontgomeryStairs.Pages
{
    public sealed partial class KeyManager : Page
    {
        public KeyManager()
        {
            InitializeComponent();
        }

        protected override void OnNavigatedTo(NavigationEventArgs e)
        {
            base.OnNavigatedTo(e);
            RefreshUsersTable();
        }

        private void RefreshUsersTable()
        {
            var registry = KdcStorage.LoadRegistry();
            UsersTableListView.ItemsSource = registry.Users;
            CurrentUserComboBox.ItemsSource = registry.Users;

            if (KdcStorage.CurrentUser != null)
            {
                var active = registry.Users.FirstOrDefault(u => u.Id == KdcStorage.CurrentUser.Id);
                CurrentUserComboBox.SelectedItem = active ?? registry.Users.FirstOrDefault();
            }
        }

        private void CurrentUserComboBox_SelectionChanged(object sender, SelectionChangedEventArgs e)
        {
            if (CurrentUserComboBox.SelectedItem is KdcUser selected)
            {
                KdcStorage.CurrentUser = selected;
            }
        }

        private async void RegisterUser_Click(object sender, RoutedEventArgs e)
        {
            if (string.IsNullOrWhiteSpace(NewUserNameBox.Text))
            {
                await ShowDialogAsync("Ошибка", "Введите имя нового абонента.");
                return;
            }

            try
            {
                var (user, keyPath) = await KdcStorage.RegisterNewUserAsync(NewUserNameBox.Text);
                if (user == null)
                    return;

                NewUserNameBox.Text = string.Empty;
                RefreshUsersTable();

                await ShowDialogAsync(
                    "Абонент зарегистрирован",
                    $"Абонент «{user.UserName}» добавлен в таблицу ЦРК и выбран текущим пользователем.\n\n" +
                    $"Закрытый ключ сохранён в файл:\n{keyPath}");
            }
            catch (Exception ex)
            {
                await ShowDialogAsync("Ошибка регистрации", ex.Message);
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
