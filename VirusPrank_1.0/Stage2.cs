#nullable disable
using System;
using System.Drawing;
using System.Windows.Forms;

namespace VirusPr_1._0
{
    public class FakeBsodForm : Form
    {
        private Label lblPercent;
        private System.Windows.Forms.Timer bsodTimer;
        private int bsodPercent = 0;

        public FakeBsodForm()
        {
            this.Text = "System Error";
            this.BackColor = Color.FromArgb(0, 120, 215);
            this.ForeColor = Color.White;
            this.FormBorderStyle = FormBorderStyle.None;
            this.WindowState = FormWindowState.Maximized;
            this.TopMost = true;
            this.KeyPreview = true;

            Panel content = new Panel();
            content.BackColor = Color.FromArgb(0, 120, 215);
            content.Dock = DockStyle.Fill;
            this.Controls.Add(content);

            Label lblSmile = new Label();
            lblSmile.Text = ":( ";
            lblSmile.Font = new Font("Segoe UI", 90f, FontStyle.Regular);
            lblSmile.ForeColor = Color.White;
            lblSmile.BackColor = Color.Transparent;
            lblSmile.AutoSize = true;
            lblSmile.Location = new Point(90, 140);
            content.Controls.Add(lblSmile);

            Label lblMsg = new Label();
            lblMsg.Text =
                "Your PC ran into a problem and needs to restart. We're\r\n" +
                "just collecting some error info, and then we'll restart for\r\n" +
                "you.";
            lblMsg.Font = new Font("Segoe UI", 24f, FontStyle.Regular);
            lblMsg.ForeColor = Color.White;
            lblMsg.BackColor = Color.Transparent;
            lblMsg.AutoSize = true;
            lblMsg.Location = new Point(95, 340);
            content.Controls.Add(lblMsg);

            lblPercent = new Label();
            lblPercent.Text = "0% complete";
            lblPercent.Font = new Font("Segoe UI", 22f, FontStyle.Regular);
            lblPercent.ForeColor = Color.White;
            lblPercent.BackColor = Color.Transparent;
            lblPercent.AutoSize = true;
            lblPercent.Location = new Point(95, 520);
            content.Controls.Add(lblPercent);

            Label lblInfo = new Label();
            lblInfo.Text =
                "For more information about this issue and possible fixes, visit https://www.windows.com/stopcode\r\n\r\n" +
                "If you call a support person, give them this info:\r\n" +
                "Stop code: CRITICAL_PROCESS_DIED";
            lblInfo.Font = new Font("Segoe UI", 10.5f, FontStyle.Regular);
            lblInfo.ForeColor = Color.White;
            lblInfo.BackColor = Color.Transparent;
            lblInfo.AutoSize = true;
            lblInfo.Location = new Point(95, 620);
            content.Controls.Add(lblInfo);

            bsodTimer = new System.Windows.Forms.Timer();
            bsodTimer.Interval = 5000;
            bsodTimer.Tick += BsodTimer_Tick;
            bsodTimer.Start();

            this.Deactivate += FakeBsodForm_Deactivate;
        }

        private void BsodTimer_Tick(object sender, EventArgs e)
        {
            bsodPercent += 10;

            if (bsodPercent > 100)
                bsodPercent = 100;

            lblPercent.Text = bsodPercent + "% complete";

            if (bsodPercent >= 100)
            {
                bsodTimer.Stop();

                if (Settings.RebootAfterBsod == 1)
                {
                    NativeMethods.Reboot();
                }
            }
        }

        private void FakeBsodForm_Deactivate(object sender, EventArgs e)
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
            Cursor.Hide();
            this.Activate();
        }

        protected override void OnFormClosed(FormClosedEventArgs e)
        {
            bsodTimer.Stop();
            Cursor.Show();
            base.OnFormClosed(e);
        }

        protected override bool ProcessCmdKey(ref Message msg, Keys keyData)
        {
            if (keyData == (Keys.Alt | Keys.F4))
            {
                this.Close();
                return true;
            }

            if (keyData == Keys.F11)
            {
                if (Settings.F11ExitLocked == 0)
                    this.Close();
                return true;
            }

            if (HotkeySettings.IsCloseCscl(keyData))
            {
                if (this.Owner is CheckingSystemCompromiseLockout cscl)
                {
                    cscl.ForceClose();
                }
                else
                {
                    this.Close();
                }
                return true;
            }

            return base.ProcessCmdKey(ref msg, keyData);
        }
    }
}