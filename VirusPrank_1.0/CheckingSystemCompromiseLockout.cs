#nullable disable
using System;
using System.Drawing;
using System.Text.RegularExpressions;
using System.Windows.Forms;

namespace VirusPr_1._0
{
    public static class HotkeySettings
    {
        // Меняй только эти две строки:
        public const Keys CloseCsclModifiers = Keys.Alt;
        public const Keys CloseCsclKey = Keys.F7;

        public static bool IsCloseCscl(Keys keyData)
        {
            return keyData == (CloseCsclModifiers | CloseCsclKey);
        }
    }

    public class CheckingSystemCompromiseLockout : Form
    {
        // Имя этой консоли для команд ViPr_Consol
        public const string ConsoleName = "cscl";

        public static CheckingSystemCompromiseLockout Current;

        private TextBox console;
        private System.Windows.Forms.Timer scanTimer;
        private System.Windows.Forms.Timer stepTimer;
        private FakeBsodForm bsod;
        private Random rng = new Random();

        private int step = 0;
        private bool allowClose = false;
        private bool readyForQuestions = false;
        private bool inputEnabled = true;
        private bool linkClicked = false;
        private bool scanningSfc = false;
        private bool scanningRecovery = false;
        private bool suppressBsodClosedText = false;

        private string currentInput = "";
        private int scanElapsed = 0;
        private int scanDuration = 0;
        private int progressStartIndex = 0;

        public CheckingSystemCompromiseLockout()
        {
            Current = this;

            this.Text = "C:\\Windows\\System32\\cmd.exe";
            this.Icon = AppIcon.GetConsole();
            this.BackColor = Color.Black;
            this.ForeColor = Color.LightGray;
            this.StartPosition = FormStartPosition.CenterScreen;
            this.TopMost = true;
            this.KeyPreview = true;

            if (Settings.FullscreenMode == 1)
            {
                this.FormBorderStyle = FormBorderStyle.None;
                this.WindowState = FormWindowState.Maximized;
            }
            else
            {
                this.FormBorderStyle = FormBorderStyle.Sizable;
                this.WindowState = FormWindowState.Normal;
                this.Size = new Size(820, 460);
            }

            console = new TextBox();
            console.Multiline = true;
            console.ReadOnly = true;
            console.BackColor = Color.Black;
            console.ForeColor = Color.LightGray;
            console.Font = new Font("Consolas", 14f);
            console.BorderStyle = BorderStyle.None;
            console.Dock = DockStyle.Fill;
            console.ScrollBars = ScrollBars.Vertical;
            console.TabStop = false;
            console.ShortcutsEnabled = false;
            this.Controls.Add(console);

            console.Text =
                "Microsoft Windows [Version 10.0.26100.0]\r\n" +
                "(c) Корпорация Майкрософт. Все права защищены.\r\n\r\n" +
                "C:\\Windows\\System32> scan /threats\r\n" +
                "Обнаружена подозрительная активность...\r\n" +
                "Попытка блокировки доступа...\r\n\r\n" +
                "Для диагностики требуется ввести команду: sfc /scannow\r\n" +
                "[ НАЖМИТЕ СЮДА, ЧТОБЫ ВВЕСТИ sfc /scannow ]\r\n" +
                "[Alt+F4 — проверить реакцию BSOD]\r\n\r\n" +
                "C:\\Windows\\System32> ";

            this.KeyDown += CheckingForm_KeyDown;
            this.KeyPress += CheckingForm_KeyPress;
            this.FormClosing += CheckingForm_FormClosing;

            console.MouseClick += Console_MouseClick;
            console.MouseMove += Console_MouseMove;

            this.Deactivate += CheckingForm_Deactivate;

            scanTimer = new System.Windows.Forms.Timer();
            scanTimer.Interval = 1000;
            scanTimer.Tick += ScanTimer_Tick;

            stepTimer = new System.Windows.Forms.Timer();
            stepTimer.Interval = 1500;
            stepTimer.Tick += StepTimer_Tick;
        }

        public void ForceClose()
        {
            allowClose = true;
            scanTimer.Stop();
            stepTimer.Stop();

            if (bsod != null && !bsod.IsDisposed)
            {
                suppressBsodClosedText = true;
                bsod.Close();
                bsod = null;
                suppressBsodClosedText = false;
            }

            this.Close();
        }

        public bool CancelSfcScanByUserCommand()
        {
            if (!scanningSfc)
                return false;

            scanTimer.Stop();
            scanningSfc = false;
            scanElapsed = 0;
            currentInput = "";
            inputEnabled = true;

            string userName = Environment.UserName;

            AppendText("\r\n\r\nsfc /scannow был прекращен неизвестной командой пользователя " + userName + "\r\n");
            AppendText("C:\\Windows\\System32> ");

            CustomConsoleForm.LogExternal("Скан sfc /scannow остановлен командой пользователя.");

            return true;
        }

        public bool CancelRecoveryScanByUserCommand()
        {
            if (!scanningRecovery)
                return false;

            scanTimer.Stop();
            scanningRecovery = false;
            scanElapsed = 0;
            currentInput = "";
            inputEnabled = true;

            string userName = Environment.UserName;

            AppendText("\r\n\r\nrecovery kiet был прекращен неизвестной командой пользователя " + userName + "\r\n");
            AppendText("C:\\Windows\\System32> ");

            CustomConsoleForm.LogExternal("Скан recovery kiet остановлен командой пользователя.");

            return true;
        }

        public void StartSfcByConsoleCommand()
        {
            PrepareForNewScan();

            AppendText("\r\nC:\\Windows\\System32> sfc /scannow\r\n");
            inputEnabled = false;
            linkClicked = true;
            currentInput = "";

            StartSfcScan();
        }

        public void StartRecoveryByConsoleCommand()
        {
            PrepareForNewScan();

            AppendText("\r\nC:\\Windows\\System32> scan /recovery kiet\r\n");
            inputEnabled = false;
            linkClicked = true;
            currentInput = "";

            StartRecoveryScan();
        }

        private void PrepareForNewScan()
        {
            scanTimer.Stop();
            stepTimer.Stop();

            scanningSfc = false;
            scanningRecovery = false;
            readyForQuestions = false;
            step = 0;
            scanElapsed = 0;
            currentInput = "";
            allowClose = false;

            if (bsod != null && !bsod.IsDisposed)
            {
                suppressBsodClosedText = true;
                bsod.Close();
                bsod = null;
                suppressBsodClosedText = false;
            }
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (HotkeySettings.IsCloseCscl(keyData))
            {
                ForceClose();
                return true;
            }

            return base.ProcessCmdKey(ref msg, keyData);
        }

        protected override void OnShown(EventArgs e)
        {
            base.OnShown(e);
            this.Activate();
            console.SelectionStart = console.Text.Length;
            console.ScrollToCaret();
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            if (Current == this)
                Current = null;

            scanTimer.Stop();
            stepTimer.Stop();

            if (bsod != null && !bsod.IsDisposed)
            {
                suppressBsodClosedText = true;
                bsod.Close();
            }

            base.OnFormClosed(e);
        }

        private void CheckingForm_Deactivate(object sender, EventArgs e)
        {
            if (Settings.CoverStartMenu == 1 && !allowClose && bsod == null)
            {
                this.BeginInvoke(new Action(() =>
                {
                    if (Settings.CoverStartMenu == 1 && !this.IsDisposed && this.Visible && bsod == null && !allowClose)
                    {
                        this.TopMost = true;
                        this.Activate();
                    }
                }));
            }
        }

        private void Console_MouseMove(object sender, MouseEventArgs e)
        {
            if (scanningSfc || scanningRecovery || !inputEnabled)
                return;

            int charIndex = console.GetCharIndexFromPosition(e.Location);
            int lineIndex = console.GetLineFromCharIndex(charIndex);

            if (lineIndex >= 0 && lineIndex < console.Lines.Length)
            {
                string line = console.Lines[lineIndex];
                if (line.Contains("НАЖМИТЕ СЮДА") && !linkClicked)
                {
                    this.Cursor = Cursors.Hand;
                    return;
                }
            }
            this.Cursor = Cursors.Default;
        }

        private void Console_MouseClick(object sender, MouseEventArgs e)
        {
            if (linkClicked || scanningSfc || scanningRecovery || !inputEnabled)
                return;

            int charIndex = console.GetCharIndexFromPosition(e.Location);
            int lineIndex = console.GetLineFromCharIndex(charIndex);

            if (lineIndex >= 0 && lineIndex < console.Lines.Length)
            {
                string line = console.Lines[lineIndex];
                if (line.Contains("НАЖМИТЕ СЮДА"))
                {
                    linkClicked = true;
                    this.Cursor = Cursors.Default;

                    if (currentInput.Length > 0)
                    {
                        console.Select(console.Text.Length - currentInput.Length, currentInput.Length);
                        console.SelectedText = "";
                    }

                    currentInput = "sfc /scannow";
                    AppendText(currentInput);
                }
            }
        }

        private void CheckingForm_KeyPress(object sender, KeyPressEventArgs e)
        {
            if (!inputEnabled || scanningSfc || scanningRecovery || bsod != null)
                return;

            if (char.IsControl(e.KeyChar))
                return;

            e.Handled = true;
            currentInput += e.KeyChar;
            AppendText(e.KeyChar.ToString());
        }

        private void CheckingForm_KeyDown(object sender, KeyEventArgs e)
        {
            if (HotkeySettings.IsCloseCscl(e.KeyData))
            {
                e.SuppressKeyPress = true;
                ForceClose();
                return;
            }

            if (e.KeyCode == Keys.F11)
            {
                e.SuppressKeyPress = true;
                e.Handled = true;

                if (Settings.F11ExitLocked == 0)
                    ExitFullscreen();
                return;
            }

            if (inputEnabled && !scanningSfc && !scanningRecovery)
            {
                if (e.KeyCode == Keys.Back)
                {
                    e.SuppressKeyPress = true;

                    if (currentInput.Length > 0)
                    {
                        currentInput = currentInput.Substring(0, currentInput.Length - 1);
                        console.Select(console.Text.Length - 1, 1);
                        console.SelectedText = "";
                        console.SelectionStart = console.Text.Length;
                        console.ScrollToCaret();
                    }
                    return;
                }

                if (e.KeyCode == Keys.Enter)
                {
                    e.SuppressKeyPress = true;
                    ProcessCommand();
                    return;
                }

                return;
            }

            if (e.KeyCode != Keys.Space && e.KeyCode != Keys.Enter)
                return;

            e.SuppressKeyPress = true;

            if (readyForQuestions)
                AdvanceStep();
        }

        private void ProcessCommand()
        {
            string cmd = currentInput.Trim();
            cmd = Regex.Replace(cmd, @"\s+", " ").ToLowerInvariant();

            if (cmd == "sfc /scannow")
            {
                inputEnabled = false;
                currentInput = "";
                StartSfcScan();
            }
            else
            {
                AppendText("\r\nДанная команда не существует\r\nC:\\Windows\\System32> ");
                currentInput = "";
            }
        }

        private void ExitFullscreen()
        {
            this.FormBorderStyle = FormBorderStyle.Sizable;
            this.WindowState = FormWindowState.Normal;
            this.Size = new Size(820, 460);
            this.StartPosition = FormStartPosition.Manual;

            var area = Screen.FromControl(this).WorkingArea;
            this.Location = new Point(
                area.Left + (area.Width - this.Width) / 2,
                area.Top + (area.Height - this.Height) / 2
            );
        }

        private void StartSfcScan()
        {
            scanningSfc = true;
            scanElapsed = 0;
            scanDuration = Settings.SfcDurationSeconds;

            AppendText("\r\n");
            progressStartIndex = console.Text.Length;
            AppendText("Проверка sfc /scannow: 0% завершено");

            CustomConsoleForm.LogExternal("Запущен скан sfc /scannow.");

            scanTimer.Interval = 1000;
            scanTimer.Start();
        }

        private void StartRecoveryScan()
        {
            scanningRecovery = true;
            scanElapsed = 0;
            scanDuration = Settings.RecoveryDurationSeconds;

            AppendText("\r\nЗапуск автоматического устранения: recovery kiet...\r\n");

            progressStartIndex = console.Text.Length;
            AppendText("Проверка recovery kiet: 0% завершено");

            CustomConsoleForm.LogExternal("Запущен скан recovery kiet.");

            scanTimer.Interval = 1000;
            scanTimer.Start();
        }

        private void ScanTimer_Tick(object sender, EventArgs e)
        {
            scanElapsed++;

            int percent = (int)Math.Round((double)scanElapsed * 100.0 / scanDuration);
            if (percent > 100) percent = 100;

            string label = scanningSfc ? "Проверка sfc /scannow" : "Проверка recovery kiet";
            string line = $"{label}: {percent}% завершено";

            console.Select(progressStartIndex, console.Text.Length - progressStartIndex);
            console.SelectedText = line;
            console.SelectionStart = console.Text.Length;
            console.ScrollToCaret();

            if (scanElapsed >= scanDuration)
            {
                scanTimer.Stop();

                if (scanningSfc)
                {
                    scanningSfc = false;

                    AppendText("\r\n\r\nПроверка sfc /scannow завершена. Наличие и подлинность ошибок, вирусов и блокировок подтверждены.\r\n");
                    CustomConsoleForm.LogExternal("Скан sfc /scannow завершён.");

                    StartRecoveryScan();
                }
                else if (scanningRecovery)
                {
                    scanningRecovery = false;
                    bool success = RollOutcome();

                    if (!success)
                    {
                        AppendText("\r\n\r\nОбнаружены критические ошибки. Восстановление невозможно.\r\n");
                        CustomConsoleForm.LogExternal("Скан recovery kiet завершён. Обнаружены критические ошибки.");
                        OpenBsod();
                    }
                    else
                    {
                        AppendText("\r\n\r\nУстранение ошибок, вирусов и блокировок успешно завершено.\r\n\r\n");
                        AppendText("[ ПРОБЕЛ или ENTER — продолжить ]\r\n");
                        CustomConsoleForm.LogExternal("Скан recovery kiet успешно завершён.");
                        readyForQuestions = true;
                        step = 0;
                    }
                }
            }
        }

        private bool RollOutcome()
        {
            if (Settings.OutcomeOverride == 1) return true;
            if (Settings.OutcomeOverride == 0) return false;
            return rng.Next(0, 2) == 1;
        }

        private void StepTimer_Tick(object sender, EventArgs e)
        {
            stepTimer.Stop();
            AdvanceStep();
        }

        private void AdvanceStep()
        {
            step++;

            if (step == 1)
            {
                AppendText(
                    "\r\nC:\\Windows\\System32> start recovery --user\r\n" +
                    "Запуск команды восстановления...\r\n" +
                    "Вопрос 1/2: Подтвердить действие? [ENTER / ПРОБЕЛ — Да]\r\n");
            }
            else if (step == 2)
            {
                AppendText(
                    "\r\nВопрос 2/2: Проверка завершена. [ENTER / ПРОБЕЛ — Далее]\r\n");
            }
            else if (step == 3)
            {
                AppendText("\r\nВы авторизованы.\r\n");
                stepTimer.Interval = 1500;
                stepTimer.Start();
            }
            else if (step == 4)
            {
                stepTimer.Interval = 1800;
                stepTimer.Start();
            }
            else
            {
                allowClose = true;
                this.Close();
            }
        }

        private void AppendText(string text)
        {
            console.AppendText(text);
            console.SelectionStart = console.Text.Length;
            console.ScrollToCaret();
        }

        private void OpenBsod()
        {
            if (bsod != null) return;

            scanTimer.Stop();
            stepTimer.Stop();

            CustomConsoleForm.LogExternal("Выведен экран BSOD.");

            bsod = new FakeBsodForm();
            var currentBsod = bsod;

            currentBsod.FormClosed += (s, args) =>
            {
                if (bsod == currentBsod)
                    bsod = null;

                if (allowClose || suppressBsodClosedText)
                    return;

                if (Settings.AuthorizeAfterBsod == 1)
                {
                    AppendText("\r\nC:\\Windows\\System32> status\r\nВы авторизованы.\r\n");
                    step = 3;
                    stepTimer.Interval = 1500;
                    stepTimer.Start();
                }
                else
                {
                    scanningSfc = false;
                    scanningRecovery = false;
                    inputEnabled = true;
                    AppendText("\r\nC:\\Windows\\System32> ");
                }
            };

            currentBsod.Show(this);
        }

        private void CheckingForm_FormClosing(object sender, FormClosingEventArgs e)
        {
            if (!allowClose && e.CloseReason == CloseReason.UserClosing && bsod == null)
            {
                e.Cancel = true;
                OpenBsod();
            }
        }
    }
}