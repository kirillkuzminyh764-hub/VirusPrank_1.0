#nullable disable
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

namespace VirusPr_1._0
{
    internal static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            try
            {
                var current = Process.GetCurrentProcess();
                bool killedAny = false;

                foreach (var p in Process.GetProcessesByName(current.ProcessName))
                {
                    if (p.Id != current.Id)
                    {
                        try
                        {
                            p.Kill();
                            killedAny = true;
                        }
                        catch { }
                    }
                }

                if (killedAny)
                    Thread.Sleep(250);
            }
            catch { }

            bool configOnly = false;
            if (args != null)
            {
                foreach (string a in args)
                {
                    if (a.Equals("--config", StringComparison.OrdinalIgnoreCase) ||
                        a.Equals("-config", StringComparison.OrdinalIgnoreCase) ||
                        a.Equals("/config", StringComparison.OrdinalIgnoreCase))
                    {
                        configOnly = true;
                        break;
                    }
                }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            if (configOnly)
            {
                Application.Run(new ConfigForm());
                return;
            }

            bool createdNew;
            using (var mutex = new Mutex(true, "VirusPr_1_0_SingleInstance_Mutex", out createdNew))
            {
                if (!createdNew)
                    return;

                var hotkeyForm = new HotkeyForm();
                hotkeyForm.Show();

                Application.Run(new StartForm());
                hotkeyForm.Close();
            }
        }
    }

    public static class AppIcon
    {
        private static Icon _app;
        private static Icon _con;

        private static Icon Load(string suffix, Icon fallback)
        {
            try
            {
                var asm = typeof(AppIcon).Assembly;
                foreach (var n in asm.GetManifestResourceNames())
                {
                    if (n.EndsWith(suffix, StringComparison.OrdinalIgnoreCase))
                    {
                        using (var s = asm.GetManifestResourceStream(n))
                        using (var ms = new MemoryStream())
                        {
                            s.CopyTo(ms);
                            ms.Position = 0;
                            return new Icon(ms);
                        }
                    }
                }
            }
            catch { }

            try
            {
                var p = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, suffix);
                if (File.Exists(p)) return new Icon(p);
            }
            catch { }

            try { return Icon.ExtractAssociatedIcon(Application.ExecutablePath) ?? fallback; }
            catch { return fallback; }
        }

        public static Icon Get()
        {
            if (_app == null) _app = Load("logo.ico", SystemIcons.Application);
            return _app;
        }

        public static Icon GetConsole()
        {
            if (_con == null) _con = Load("console.ico", Get());
            return _con;
        }
    }

    public static class Settings
    {
        public static int FullscreenMode = 1;           // 0 — окно, 1 — полный экран
        public static int F11ExitLocked = 0;             // 0 — F11 выходит, 1 — заблокирован
        public static int CoverStartMenu = 1;            // 1 — перекрывать Пуск, 0 — не перекрывать
        public static int OutcomeOverride = -1;          // -1 — рандом, 0 — BSOD, 1 — успех
        public static int SfcDurationSeconds = 60;
        public static int RecoveryDurationSeconds = 300;
        public static int RebootAfterBsod = 0;           // 0 — нет, 1 — реальная перезагрузка (BSOD и окно перезагрузки)
        public static int AuthorizeAfterBsod = 0;        // 0 — без авторизации после BSOD, 1 — выводить «Вы авторизованы»
    }

    public static class NativeMethods
    {
        [DllImport("user32.dll", SetLastError = true)]
        private static extern bool ExitWindowsEx(uint uFlags, uint dwReason);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool AdjustTokenPrivileges(
            IntPtr TokenHandle, bool DisableAllPrivileges,
            ref TOKEN_PRIVILEGES NewState, int BufferLength,
            IntPtr PreviousState, IntPtr ReturnLength);

        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool OpenProcessToken(
            IntPtr ProcessHandle, uint DesiredAccess, out IntPtr TokenHandle);

        [DllImport("kernel32.dll")]
        private static extern IntPtr GetCurrentProcess();

        [DllImport("advapi32.dll", SetLastError = true, CharSet = CharSet.Auto)]
        private static extern bool LookupPrivilegeValue(
            string lpSystemName, string lpName, out LUID lpLuid);

        [StructLayout(LayoutKind.Sequential)]
        private struct LUID { public uint LowPart; public int HighPart; }

        [StructLayout(LayoutKind.Sequential)]
        private struct TOKEN_PRIVILEGES
        {
            public uint PrivilegeCount;
            public LUID Luid;
            public uint Attributes;
        }

        private const uint TOKEN_ADJUST_PRIVILEGES = 0x0020;
        private const uint TOKEN_QUERY = 0x0008;
        private const uint SE_PRIVILEGE_ENABLED = 0x00000002;
        private const uint EWX_REBOOT = 0x00000002;
        private const uint EWX_FORCEIFHUNG = 0x00000010;

        public static void Reboot()
        {
            IntPtr token;
            if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, out token))
                return;

            LUID luid;
            if (!LookupPrivilegeValue(null, "SeShutdownPrivilege", out luid))
                return;

            TOKEN_PRIVILEGES tp = new TOKEN_PRIVILEGES();
            tp.PrivilegeCount = 1;
            tp.Luid = luid;
            tp.Attributes = SE_PRIVILEGE_ENABLED;

            int size = Marshal.SizeOf(typeof(TOKEN_PRIVILEGES));
            AdjustTokenPrivileges(token, false, ref tp, size, IntPtr.Zero, IntPtr.Zero);

            ExitWindowsEx(EWX_REBOOT | EWX_FORCEIFHUNG, 0);
        }
    }

    public static class RebootControl
    {
        public static StartForm CurrentStartForm;
        public static FakeRebootForm CurrentRebootForm;
        public static bool SkipNextReboot = false;
        public static bool RebootSkippedSuccessfully = false;

        public static bool SkipReboot()
        {
            SkipNextReboot = true;

            int savedCover = Settings.CoverStartMenu;
            Settings.CoverStartMenu = 0;

            bool closedAny = false;

            Action closeAction = () =>
            {
                var openForms = new List<Form>();
                foreach (Form f in Application.OpenForms)
                    openForms.Add(f);

                foreach (Form f in openForms)
                {
                    if (f is FakeRebootForm fr && !fr.IsDisposed)
                    {
                        bool wasVisible = fr.Visible;
                        fr.Hide();
                        fr.Close();
                        if (wasVisible)
                            closedAny = true;
                    }
                    else if (f is StartForm sf && !sf.IsDisposed)
                    {
                        bool wasVisible = sf.Visible;
                        sf.CancelAndHide();
                        if (wasVisible)
                            closedAny = true;
                    }
                }

                CurrentRebootForm = null;
            };

            if (CurrentRebootForm != null && !CurrentRebootForm.IsDisposed)
            {
                if (CurrentRebootForm.InvokeRequired)
                    CurrentRebootForm.Invoke(closeAction);
                else
                    closeAction();
            }
            else
            {
                closeAction();
            }

            if (closedAny)
                RebootSkippedSuccessfully = true;

            Settings.CoverStartMenu = savedCover;
            return closedAny;
        }
    }

    public class ConfigForm : Form
    {
        private TextBox output;
        private TextBox input;
        private bool waitingForValue = false;
        private int selectedOption = 0;

        public ConfigForm()
        {
            this.Text = "Настройки (консоль)";
            this.Icon = AppIcon.GetConsole();
            this.Size = new Size(700, 500);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.BackColor = Color.Black;
            this.ForeColor = Color.LightGray;
            this.Font = new Font("Consolas", 12f);
            this.TopMost = true;

            input = new TextBox();
            input.BackColor = Color.Black;
            input.ForeColor = Color.LightGray;
            input.Font = new Font("Consolas", 12f);
            input.BorderStyle = BorderStyle.FixedSingle;
            input.Dock = DockStyle.Bottom;
            input.KeyDown += Input_KeyDown;
            this.Controls.Add(input);

            output = new TextBox();
            output.Multiline = true;
            output.ReadOnly = true;
            output.BackColor = Color.Black;
            output.ForeColor = Color.LightGray;
            output.Font = new Font("Consolas", 12f);
            output.BorderStyle = BorderStyle.None;
            output.Dock = DockStyle.Fill;
            output.ScrollBars = ScrollBars.Vertical;
            this.Controls.Add(output);

            PrintMenu();
            input.Focus();
        }

        private void PrintMenu()
        {
            output.AppendText("=== Настройки ===\r\n");
            output.AppendText($"1. FullscreenMode = {Settings.FullscreenMode} (0/1)\r\n");
            output.AppendText($"2. F11ExitLocked = {Settings.F11ExitLocked} (0/1)\r\n");
            output.AppendText($"3. CoverStartMenu = {Settings.CoverStartMenu} (0/1)\r\n");
            output.AppendText($"4. OutcomeOverride = {Settings.OutcomeOverride} (-1/0/1)\r\n");
            output.AppendText($"5. SfcDurationSeconds = {Settings.SfcDurationSeconds}\r\n");
            output.AppendText($"6. RecoveryDurationSeconds = {Settings.RecoveryDurationSeconds}\r\n");
            output.AppendText($"7. RebootAfterBsod = {Settings.RebootAfterBsod} (0/1) — перезагрузка после BSOD\r\n");
            output.AppendText($"8. AuthorizeAfterBsod = {Settings.AuthorizeAfterBsod} (0/1)\r\n");
            output.AppendText($"9. RebootOnRebootWindow = {Settings.RebootAfterBsod} (0/1) — реальная перезагрузка в окне перезагрузки («Сейчас» / «Через 5 сек»)\r\n");
            output.AppendText("\r\nВведите номер пункта и нажмите Enter:\r\n");
            output.SelectionStart = output.Text.Length;
            output.ScrollToCaret();
        }

        private void Input_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.KeyCode != Keys.Enter) return;
            e.SuppressKeyPress = true;

            string text = input.Text.Trim();
            input.Text = "";
            if (text.Length == 0) return;

            if (!waitingForValue)
            {
                if (int.TryParse(text, out int num) && num >= 1 && num <= 9)
                {
                    selectedOption = num;
                    waitingForValue = true;
                    output.AppendText($"\r\nВыбран пункт {num}. Введите новое значение:\r\n");
                }
                else
                {
                    output.AppendText("\r\nНеверный номер пункта.\r\n");
                }
            }
            else
            {
                waitingForValue = false;
                ApplyValue(selectedOption, text);
                output.AppendText("\r\n");
                PrintMenu();
            }
            output.SelectionStart = output.Text.Length;
            output.ScrollToCaret();
        }

        private void ApplyValue(int option, string text)
        {
            switch (option)
            {
                case 1:
                    if (int.TryParse(text, out int v1) && (v1 == 0 || v1 == 1)) Settings.FullscreenMode = v1;
                    else output.AppendText("Ошибка: введите 0 или 1.\r\n");
                    break;
                case 2:
                    if (int.TryParse(text, out int v2) && (v2 == 0 || v2 == 1)) Settings.F11ExitLocked = v2;
                    else output.AppendText("Ошибка: введите 0 или 1.\r\n");
                    break;
                case 3:
                    if (int.TryParse(text, out int v3) && (v3 == 0 || v3 == 1)) Settings.CoverStartMenu = v3;
                    else output.AppendText("Ошибка: введите 0 или 1.\r\n");
                    break;
                case 4:
                    if (int.TryParse(text, out int v4) && (v4 >= -1 && v4 <= 1)) Settings.OutcomeOverride = v4;
                    else output.AppendText("Ошибка: введите -1, 0 или 1.\r\n");
                    break;
                case 5:
                    if (int.TryParse(text, out int v5) && v5 > 0) Settings.SfcDurationSeconds = v5;
                    else output.AppendText("Ошибка: введите положительное число.\r\n");
                    break;
                case 6:
                    if (int.TryParse(text, out int v6) && v6 > 0) Settings.RecoveryDurationSeconds = v6;
                    else output.AppendText("Ошибка: введите положительное число.\r\n");
                    break;
                case 7:
                    if (int.TryParse(text, out int v7) && (v7 == 0 || v7 == 1)) Settings.RebootAfterBsod = v7;
                    else output.AppendText("Ошибка: введите 0 или 1.\r\n");
                    break;
                case 8:
                    if (int.TryParse(text, out int v8) && (v8 == 0 || v8 == 1)) Settings.AuthorizeAfterBsod = v8;
                    else output.AppendText("Ошибка: введите 0 или 1.\r\n");
                    break;
                case 9:
                    if (int.TryParse(text, out int v9) && (v9 == 0 || v9 == 1)) Settings.RebootAfterBsod = v9;
                    else output.AppendText("Ошибка: введите 0 или 1.\r\n");
                    break;
            }
        }
    }

    public class StartForm : Form
    {
        private Button btnNow;
        private Button btnDelay;
        private Button btnSettings;
        private System.Windows.Forms.Timer countdownTimer;
        private int countdown = 5;
        private bool triggered = false;

        public StartForm()
        {
            RebootControl.CurrentStartForm = this;

            this.Text = "Системное сообщение";
            this.Icon = AppIcon.Get();
            this.Size = new Size(560, 340);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.FormBorderStyle = FormBorderStyle.FixedDialog;
            this.MaximizeBox = false;
            this.MinimizeBox = false;
            this.BackColor = Color.FromArgb(32, 32, 32);
            this.ForeColor = Color.White;
            this.Font = new Font("Segoe UI", 11f);

            Label lblTitle = new Label();
            lblTitle.Text = "Требуется перезагрузка компьютера";
            lblTitle.Font = new Font("Segoe UI", 16f, FontStyle.Bold);
            lblTitle.ForeColor = Color.White;
            lblTitle.TextAlign = ContentAlignment.MiddleCenter;
            lblTitle.Location = new Point(20, 35);
            lblTitle.Size = new Size(505, 40);
            this.Controls.Add(lblTitle);

            Label lblSub = new Label();
            lblSub.Text = "Для корректной работы программы необходимо перезагрузить компьютер.";
            lblSub.Font = new Font("Segoe UI", 11f);
            lblSub.ForeColor = Color.LightGray;
            lblSub.TextAlign = ContentAlignment.MiddleCenter;
            lblSub.Location = new Point(30, 85);
            lblSub.Size = new Size(485, 50);
            this.Controls.Add(lblSub);

            btnNow = new Button();
            btnNow.Text = "Перезагрузить сейчас";
            btnNow.Font = new Font("Segoe UI", 11f, FontStyle.Bold);
            btnNow.Size = new Size(210, 45);
            btnNow.Location = new Point(65, 155);
            btnNow.BackColor = Color.FromArgb(0, 120, 215);
            btnNow.ForeColor = Color.White;
            btnNow.FlatStyle = FlatStyle.Flat;
            btnNow.FlatAppearance.BorderSize = 0;
            btnNow.Click += (s, e) => TriggerReboot();
            this.Controls.Add(btnNow);

            btnDelay = new Button();
            btnDelay.Text = "Через 5 секунд";
            btnDelay.Font = new Font("Segoe UI", 11f);
            btnDelay.Size = new Size(210, 45);
            btnDelay.Location = new Point(285, 155);
            btnDelay.BackColor = Color.FromArgb(60, 60, 60);
            btnDelay.ForeColor = Color.White;
            btnDelay.FlatStyle = FlatStyle.Flat;
            btnDelay.FlatAppearance.BorderSize = 1;
            btnDelay.FlatAppearance.BorderColor = Color.Gray;
            btnDelay.Click += (s, e) => StartCountdown();
            this.Controls.Add(btnDelay);

            btnSettings = new Button();
            btnSettings.Text = "Настройки";
            btnSettings.Font = new Font("Segoe UI", 9f);
            btnSettings.Size = new Size(120, 30);
            btnSettings.Location = new Point(220, 215);
            btnSettings.BackColor = Color.FromArgb(60, 60, 60);
            btnSettings.ForeColor = Color.White;
            btnSettings.FlatStyle = FlatStyle.Flat;
            btnSettings.FlatAppearance.BorderSize = 1;
            btnSettings.FlatAppearance.BorderColor = Color.Gray;
            btnSettings.Click += (s, e) => { new ConfigForm().ShowDialog(); };
            this.Controls.Add(btnSettings);

            Label lblBottom = new Label();
            lblBottom.Text = "Сохраните все несохранённые данные. Для корректной работы программы компьютер будет перезагружен.";
            lblBottom.Font = new Font("Segoe UI", 8.5f);
            lblBottom.ForeColor = Color.Gray;
            lblBottom.TextAlign = ContentAlignment.MiddleCenter;
            lblBottom.Location = new Point(20, 255);
            lblBottom.Size = new Size(505, 35);
            this.Controls.Add(lblBottom);

            countdownTimer = new System.Windows.Forms.Timer();
            countdownTimer.Interval = 1000;
            countdownTimer.Tick += CountdownTimer_Tick;
        }

        public void CancelAndHide()
        {
            countdownTimer.Stop();
            triggered = true;
            this.Hide();
        }

        private void StartCountdown()
        {
            if (triggered) return;
            btnNow.Enabled = false;
            btnDelay.Enabled = false;
            countdown = 5;
            btnDelay.Text = "Через 5 сек.";
            countdownTimer.Start();
        }

        private void CountdownTimer_Tick(object sender, EventArgs e)
        {
            countdown--;
            if (countdown > 0)
            {
                btnDelay.Text = $"Через {countdown} сек.";
            }
            else
            {
                countdownTimer.Stop();
                TriggerReboot();
            }
        }

        private void TriggerReboot()
        {
            if (triggered) return;
            triggered = true;
            countdownTimer.Stop();

            this.Hide();

            if (RebootControl.SkipNextReboot)
            {
                RebootControl.RebootSkippedSuccessfully = true;
                return;
            }

            FakeRebootForm reboot = new FakeRebootForm();
            RebootControl.CurrentRebootForm = reboot;

            reboot.FormClosed += (s, e) =>
            {
                if (RebootControl.CurrentRebootForm == reboot)
                    RebootControl.CurrentRebootForm = null;
            };

            reboot.Show();
            reboot.BringToFront();
            reboot.Activate();
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            if (RebootControl.CurrentStartForm == this)
                RebootControl.CurrentStartForm = null;
            base.OnFormClosed(e);
        }
    }

    public class FakeRebootForm : Form
    {
        private Label lbl;
        private System.Windows.Forms.Timer dotsTimer;
        private int dots = 0;

        public FakeRebootForm()
        {
            this.Text = "Перезагрузка";
            this.BackColor = Color.Black;
            this.ForeColor = Color.White;
            this.FormBorderStyle = FormBorderStyle.None;
            this.WindowState = FormWindowState.Maximized;
            this.TopMost = true;

            lbl = new Label();
            lbl.Dock = DockStyle.Fill;
            lbl.BackColor = Color.Black;
            lbl.ForeColor = Color.White;
            lbl.Font = new Font("Segoe UI", 28f, FontStyle.Regular);
            lbl.TextAlign = ContentAlignment.MiddleCenter;
            lbl.Text = "Перезагрузка";
            this.Controls.Add(lbl);

            dotsTimer = new System.Windows.Forms.Timer();
            dotsTimer.Interval = 400;
            dotsTimer.Tick += (s, e) =>
            {
                dots = (dots + 1) % 4;
                lbl.Text = "Перезагрузка" + new string('.', dots);
            };
            dotsTimer.Start();

            this.Deactivate += FakeRebootForm_Deactivate;
        }

        private void FakeRebootForm_Deactivate(object sender, EventArgs e)
        {
            if (Settings.CoverStartMenu == 1 && this.Visible && !this.IsDisposed)
            {
                this.BeginInvoke(new Action(() =>
                {
                    if (Settings.CoverStartMenu == 1 && !this.IsDisposed && this.Visible)
                    {
                        this.TopMost = true;
                        this.Activate();
                    }
                }));
            }
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);

            if (Settings.RebootAfterBsod == 1)
            {
                NativeMethods.Reboot();
                return;
            }

            Cursor.Hide();
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            dotsTimer.Stop();
            Cursor.Show();
            base.OnFormClosed(e);
        }
    }

    public class HotkeyForm : Form
    {
        [DllImport("user32.dll")]
        private static extern bool RegisterHotKey(IntPtr hWnd, int id, uint fsModifiers, uint vk);

        [DllImport("user32.dll")]
        private static extern bool UnregisterHotKey(IntPtr hWnd, int id);

        private const int WM_HOTKEY = 0x0312;

        private const uint MOD_ALT = 0x0001;
        private const uint MOD_CONTROL = 0x0002;
        private const uint MOD_SHIFT = 0x0004;
        private const uint MOD_WIN = 0x0008;

        private const uint VK_ESCAPE = 0x1B;
        private const uint VK_F6 = 0x75;

        private const int HOTKEY_CONSOLE_ID = 1;
        private const int HOTKEY_CONFIG_ID = 2;

        private CustomConsoleForm consoleForm;
        private ConfigForm configForm;

        public HotkeyForm()
        {
            this.ShowInTaskbar = false;
            this.FormBorderStyle = FormBorderStyle.None;
            this.Size = new Size(1, 1);
            this.Location = new Point(-10000, -10000);
            this.Opacity = 0;
            this.StartPosition = FormStartPosition.Manual;
        }

        protected override bool ShowWithoutActivation => true;

        protected override void OnHandleCreated(EventArgs e)
        {
            base.OnHandleCreated(e);
            RegisterHotKey(this.Handle, HOTKEY_CONSOLE_ID, MOD_WIN | MOD_SHIFT, VK_ESCAPE);
            RegisterHotKey(this.Handle, HOTKEY_CONFIG_ID, MOD_CONTROL | MOD_ALT, VK_F6);
        }

        protected override void WndProc(ref Message m)
        {
            if (m.Msg == WM_HOTKEY)
            {
                int id = m.WParam.ToInt32();

                if (id == HOTKEY_CONSOLE_ID)
                {
                    if (consoleForm == null || consoleForm.IsDisposed)
                    {
                        consoleForm = new CustomConsoleForm();
                        consoleForm.Show();
                    }

                    consoleForm.TopMost = true;
                    consoleForm.BringToFront();
                    consoleForm.FocusConsole();
                }
                else if (id == HOTKEY_CONFIG_ID)
                {
                    if (configForm == null || configForm.IsDisposed)
                    {
                        configForm = new ConfigForm();
                        configForm.Show();
                    }

                    configForm.TopMost = true;
                    configForm.BringToFront();
                    configForm.Activate();
                }
            }
            base.WndProc(ref m);
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            UnregisterHotKey(this.Handle, HOTKEY_CONSOLE_ID);
            UnregisterHotKey(this.Handle, HOTKEY_CONFIG_ID);
            base.OnFormClosed(e);
        }
    }

    public class CustomConsoleForm : Form
    {
        public static CustomConsoleForm Current;

        private TextBox console;
        private string currentInput = "";
        private int savedCoverStartMenu;

        public CustomConsoleForm()
        {
            Current = this;

            savedCoverStartMenu = Settings.CoverStartMenu;
            Settings.CoverStartMenu = 0;

            this.Text = "ViPr_Consol";
            this.Icon = AppIcon.GetConsole();
            this.Size = new Size(920, 520);
            this.StartPosition = FormStartPosition.CenterScreen;
            this.BackColor = Color.Black;
            this.ForeColor = Color.LightGray;
            this.Font = new Font("Consolas", 12f);
            this.TopMost = true;

            console = new TextBox();
            console.Multiline = true;
            console.BackColor = Color.Black;
            console.ForeColor = Color.LightGray;
            console.Font = new Font("Consolas", 12f);
            console.BorderStyle = BorderStyle.None;
            console.Dock = DockStyle.Fill;
            console.ScrollBars = ScrollBars.Vertical;
            console.ShortcutsEnabled = false;
            console.TabStop = true;
            console.KeyDown += Console_KeyDown;
            console.KeyPress += Console_KeyPress;
            console.MouseDown += Console_MouseDown;
            this.Controls.Add(console);

            console.Text =
                "ViPr_Consol\r\n" +
                "Введите 'help' для списка команд.\r\n\r\n" +
                "ViPr_Consol> ";

            this.Shown += (s, e) => FocusConsole();
        }

        public static void LogExternal(string message)
        {
            var form = Current;
            if (form == null || form.IsDisposed)
                return;

            if (!form.IsHandleCreated)
                return;

            if (form.InvokeRequired)
            {
                form.BeginInvoke(new Action(() => form.AppendLog(message)));
            }
            else
            {
                form.AppendLog(message);
            }
        }

        private void AppendLog(string message)
        {
            if (this.IsDisposed)
                return;

            if (currentInput.Length > 0)
            {
                console.Select(console.Text.Length - currentInput.Length, currentInput.Length);
                console.SelectedText = "";
            }

            console.AppendText("\r\n[cscl] " + message + "\r\nViPr_Consol> ");

            if (currentInput.Length > 0)
            {
                console.AppendText(currentInput);
            }

            console.SelectionStart = console.Text.Length;
            console.ScrollToCaret();
        }

        public void FocusConsole()
        {
            this.Activate();
            this.BringToFront();
            console.Focus();
            console.SelectionStart = console.Text.Length;
            console.ScrollToCaret();
        }

        private void Console_MouseDown(object sender, MouseEventArgs e)
        {
            this.BeginInvoke(new Action(() =>
            {
                console.SelectionStart = console.Text.Length;
                console.ScrollToCaret();
                console.Focus();
            }));
        }

        private void Console_KeyPress(object sender, KeyPressEventArgs e)
        {
            if (char.IsControl(e.KeyChar))
                return;

            e.Handled = true;
            currentInput += e.KeyChar;
            console.AppendText(e.KeyChar.ToString());
        }

        private void Console_KeyDown(object sender, KeyEventArgs e)
        {
            if (e.KeyCode == Keys.Back)
            {
                e.SuppressKeyPress = true;

                if (currentInput.Length > 0)
                {
                    currentInput = currentInput.Substring(0, currentInput.Length - 1);
                    if (console.Text.Length > 0)
                    {
                        console.Select(console.Text.Length - 1, 1);
                        console.SelectedText = "";
                    }
                    console.SelectionStart = console.Text.Length;
                    console.ScrollToCaret();
                }
                return;
            }

            if (e.KeyCode == Keys.Delete)
            {
                e.SuppressKeyPress = true;
                return;
            }

            if (e.KeyCode == Keys.Enter)
            {
                e.SuppressKeyPress = true;
                SubmitCommand();
                return;
            }

            if (e.KeyCode == Keys.Left || e.KeyCode == Keys.Right ||
                e.KeyCode == Keys.Up || e.KeyCode == Keys.Down ||
                e.KeyCode == Keys.Home || e.KeyCode == Keys.End)
            {
                e.SuppressKeyPress = true;
                console.SelectionStart = console.Text.Length;
                console.ScrollToCaret();
            }
        }

        private void SubmitCommand()
        {
            string cmd = currentInput.Trim();
            currentInput = "";

            console.AppendText("\r\n");

            if (cmd.Length == 0)
            {
                console.AppendText("ViPr_Consol> ");
                console.SelectionStart = console.Text.Length;
                console.ScrollToCaret();
                return;
            }

            if (cmd.Equals("exit", StringComparison.OrdinalIgnoreCase))
            {
                this.Close();
                return;
            }

            ProcessCommand(cmd);

            console.AppendText("ViPr_Consol> ");
            console.SelectionStart = console.Text.Length;
            console.ScrollToCaret();
        }

        private static void AddHelpLine(TextBox box, string cmd, string desc)
        {
            box.AppendText(string.Format("{0,-42} | {1}\r\n", cmd, desc));
        }

        private static bool IsCsclConsoleName(string name)
        {
            return name.Equals(CheckingSystemCompromiseLockout.ConsoleName, StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsSettingsConsoleName(string name)
        {
            return name.Equals("settings 1", StringComparison.OrdinalIgnoreCase);
        }

        private bool EnsureRebootSkipped()
        {
            if (!RebootControl.RebootSkippedSuccessfully)
            {
                console.AppendText("команда не может быть выполнена, выполните перезагрузку вашего ПК\r\n");
                return false;
            }
            return true;
        }

        private CheckingSystemCompromiseLockout GetOrCreateCscl()
        {
            var cscl = CheckingSystemCompromiseLockout.Current;
            if (cscl == null || cscl.IsDisposed)
            {
                cscl = new CheckingSystemCompromiseLockout();
                cscl.Show();
                cscl.BringToFront();
                cscl.Activate();
            }
            return cscl;
        }

        private void ShowConfigConsole()
        {
            ConfigForm cfg = new ConfigForm();
            cfg.Show();
            cfg.BringToFront();
            cfg.Activate();
        }

        private void ProcessCommand(string cmd)
        {
            string normalized = Regex.Replace(cmd, @"\s+", " ").Trim();

            if (normalized.Equals("help", StringComparison.OrdinalIgnoreCase))
            {
                console.AppendText("Для получения сведений об определенной команде наберите HELP <имя_команды>\r\n");
                console.AppendText("Где cscl — имя консоли CheckingSystemCompromiseLockout, settings 1 — имя консоли настроек.\r\n\r\n");

                AddHelpLine(console, "EXIT", "Выход из программы ViPr_Consol.");
                AddHelpLine(console, "HELP", "Вывод справочных сведений о командах ViPr_Consol.");
                AddHelpLine(console, "SKIP REBOOT WIND 1", "Пропуск окна перезагрузки.");
                AddHelpLine(console, "START CONSOL CSCL", "Запуск консоли cscl (после skip reboot wind 1).");
                AddHelpLine(console, "START CONSOL SETTINGS 1", "Запуск консоли настроек (settings 1).");
                AddHelpLine(console, "START COMAND SFC /SCANNOW CSCL", "Запуск команды sfc /scannow в консоли cscl.");
                AddHelpLine(console, "SKIP COMAND SFC /SCANNOW CSCL", "Остановка команды sfc /scannow в консоли cscl.");
                AddHelpLine(console, "START COMAND SCAN /RECOVERY KIET CSCL", "Запуск recovery kiet в консоли cscl.");
                AddHelpLine(console, "SKIP COMAND SCAN /RECOVERY KIET CSCL", "Остановка recovery kiet в консоли cscl.");
                return;
            }

            if (normalized.Equals("skip reboot wind 1", StringComparison.OrdinalIgnoreCase))
            {
                bool closed = RebootControl.SkipReboot();
                if (closed)
                    console.AppendText("Окно перезагрузки закрыто.\r\n");
                else
                    console.AppendText("Перезагрузка пропущена (окно не было открыто).\r\n");
                return;
            }

            if (normalized.StartsWith("start consol ", StringComparison.OrdinalIgnoreCase))
            {
                string target = normalized.Substring("start consol ".Length).Trim();

                if (IsCsclConsoleName(target))
                {
                    if (!EnsureRebootSkipped())
                        return;

                    GetOrCreateCscl();
                    console.AppendText("Запуск консоли " + CheckingSystemCompromiseLockout.ConsoleName + "...\r\n");
                    return;
                }

                if (IsSettingsConsoleName(target))
                {
                    ShowConfigConsole();
                    console.AppendText("Открыта консоль settings 1.\r\n");
                    return;
                }

                console.AppendText("Консоль \"" + target + "\" не найдена.\r\n");
                return;
            }

            if (normalized.StartsWith("start comand ", StringComparison.OrdinalIgnoreCase))
            {
                string rest = normalized.Substring("start comand ".Length).Trim();

                if (rest.EndsWith(" " + CheckingSystemCompromiseLockout.ConsoleName, StringComparison.OrdinalIgnoreCase))
                {
                    string commandPart = rest.Substring(0, rest.Length - CheckingSystemCompromiseLockout.ConsoleName.Length).Trim();

                    if (!EnsureRebootSkipped())
                        return;

                    if (commandPart.Equals("sfc /scannow", StringComparison.OrdinalIgnoreCase))
                    {
                        var cscl = GetOrCreateCscl();

                        if (cscl.InvokeRequired)
                            cscl.Invoke(new Action(() => { cscl.StartSfcByConsoleCommand(); }));
                        else
                            cscl.StartSfcByConsoleCommand();

                        console.AppendText("Запуск sfc /scannow в консоли " + CheckingSystemCompromiseLockout.ConsoleName + "...\r\n");
                        return;
                    }

                    if (commandPart.Equals("scan /recovery kiet", StringComparison.OrdinalIgnoreCase))
                    {
                        var cscl = GetOrCreateCscl();

                        if (cscl.InvokeRequired)
                            cscl.Invoke(new Action(() => { cscl.StartRecoveryByConsoleCommand(); }));
                        else
                            cscl.StartRecoveryByConsoleCommand();

                        console.AppendText("Запуск recovery kiet в консоли " + CheckingSystemCompromiseLockout.ConsoleName + "...\r\n");
                        return;
                    }

                    console.AppendText("Команда \"" + commandPart + "\" не поддерживается.\r\n");
                    return;
                }

                console.AppendText("Не указана известная консоль в конце команды.\r\n");
                return;
            }

            if (normalized.StartsWith("skip comand ", StringComparison.OrdinalIgnoreCase))
            {
                string rest = normalized.Substring("skip comand ".Length).Trim();

                if (rest.EndsWith(" " + CheckingSystemCompromiseLockout.ConsoleName, StringComparison.OrdinalIgnoreCase))
                {
                    string commandPart = rest.Substring(0, rest.Length - CheckingSystemCompromiseLockout.ConsoleName.Length).Trim();

                    if (commandPart.Equals("sfc /scannow", StringComparison.OrdinalIgnoreCase))
                    {
                        var cscl = CheckingSystemCompromiseLockout.Current;
                        if (cscl == null || cscl.IsDisposed)
                        {
                            console.AppendText("Консоль " + CheckingSystemCompromiseLockout.ConsoleName + " не запущена.\r\n");
                            return;
                        }

                        bool cancelled = false;

                        if (cscl.InvokeRequired)
                            cscl.Invoke(new Action(() => { cancelled = cscl.CancelSfcScanByUserCommand(); }));
                        else
                            cancelled = cscl.CancelSfcScanByUserCommand();

                        if (cancelled)
                            console.AppendText("sfc /scannow остановлен в консоли cscl.\r\n");
                        else
                            console.AppendText("Скан sfc /scannow не запущен.\r\n");

                        return;
                    }

                    if (commandPart.Equals("scan /recovery kiet", StringComparison.OrdinalIgnoreCase))
                    {
                        var cscl = CheckingSystemCompromiseLockout.Current;
                        if (cscl == null || cscl.IsDisposed)
                        {
                            console.AppendText("Консоль " + CheckingSystemCompromiseLockout.ConsoleName + " не запущена.\r\n");
                            return;
                        }

                        bool cancelled = false;

                        if (cscl.InvokeRequired)
                            cscl.Invoke(new Action(() => { cancelled = cscl.CancelRecoveryScanByUserCommand(); }));
                        else
                            cancelled = cscl.CancelRecoveryScanByUserCommand();

                        if (cancelled)
                            console.AppendText("recovery kiet остановлен в консоли cscl.\r\n");
                        else
                            console.AppendText("Скан recovery kiet не запущен.\r\n");

                        return;
                    }

                    console.AppendText("Команда \"" + commandPart + "\" не поддерживается.\r\n");
                    return;
                }

                console.AppendText("Не указана известная консоль в конце команды.\r\n");
                return;
            }

            console.AppendText("Команда не распознана: " + cmd + "\r\n");
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            if (Current == this)
                Current = null;

            Settings.CoverStartMenu = savedCoverStartMenu;
            base.OnFormClosed(e);
        }
    }
}