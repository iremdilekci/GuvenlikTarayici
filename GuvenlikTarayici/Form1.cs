using System;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace GuvenlikTarayici
{
    public partial class Form1 : Form
    {
        // UI
        private Label lblFolder;
        private TextBox txtFolder;
        private Button btnSelectFolder;
        private Button btnScan;
        private Button btnQuarantine;
        private ProgressBar progressBar1;
        private ListBox lstResults;
        private Label lblStatus;

        // Data
        private string selectedFolder = "";
        private readonly List<string> suspiciousFiles = new List<string>();

        // Heuristic rules
        private readonly string[] suspiciousExtensions =
        {
            ".exe", ".bat", ".cmd", ".vbs", ".js", ".ps1", ".scr", ".dll"
        };

        private readonly string[] suspiciousNameKeywords =
        {
            "crack", "keygen", "patch", "hack", "trojan", "virus", "malware"
        };

        // DEMO hash listeleri
        private readonly HashSet<string> blacklistHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            // Örnek: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        };

        private readonly HashSet<string> whitelistHashes = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            // Örnek: "abc123..."
        };

        public Form1()
        {
            InitializeComponent();
            SetupUI();
        }

        private void SetupUI()
        {
            this.Text = "Güvenlik Tarayıcısı / Security Scanner";
            this.StartPosition = FormStartPosition.CenterScreen;
            this.ClientSize = new Size(820, 520);

            lblFolder = new Label
            {
                Text = "Klasör / Folder:",
                Location = new Point(20, 20),
                AutoSize = true
            };

            txtFolder = new TextBox
            {
                Location = new Point(140, 16),
                Size = new Size(480, 28),
                ReadOnly = true
            };

            btnSelectFolder = new Button
            {
                Text = "Klasör Seç / Select Folder",
                Location = new Point(640, 14),
                Size = new Size(160, 32)
            };
            btnSelectFolder.Click += btnSelectFolder_Click;

            btnScan = new Button
            {
                Text = "Tara / Scan",
                Location = new Point(20, 60),
                Size = new Size(160, 32)
            };
            btnScan.Click += btnScan_Click;

            btnQuarantine = new Button
            {
                Text = "Karantinaya Al / Quarantine",
                Location = new Point(20, 100),
                Size = new Size(160, 32),
                Enabled = false
            };
            btnQuarantine.Click += btnQuarantine_Click;

            progressBar1 = new ProgressBar
            {
                Location = new Point(200, 64),
                Size = new Size(600, 24),
                Minimum = 0,
                Maximum = 100
            };

            lstResults = new ListBox
            {
                Location = new Point(20, 150),
                Size = new Size(780, 300)
            };

            lblStatus = new Label
            {
                Text = "Durum / Status: Hazır / Ready",
                Location = new Point(20, 470),
                AutoSize = true
            };

            this.Controls.Add(lblFolder);
            this.Controls.Add(txtFolder);
            this.Controls.Add(btnSelectFolder);
            this.Controls.Add(btnScan);
            this.Controls.Add(btnQuarantine);
            this.Controls.Add(progressBar1);
            this.Controls.Add(lstResults);
            this.Controls.Add(lblStatus);
        }

        private void btnSelectFolder_Click(object sender, EventArgs e)
        {
            using (var fbd = new FolderBrowserDialog())
            {
                if (fbd.ShowDialog() == DialogResult.OK)
                {
                    selectedFolder = fbd.SelectedPath;
                    txtFolder.Text = selectedFolder;

                    suspiciousFiles.Clear();
                    lstResults.Items.Clear();
                    progressBar1.Value = 0;
                    btnQuarantine.Enabled = false;

                    lblStatus.Text = "Durum / Status: Klasör seçildi";
                }
            }
        }

        private async void btnScan_Click(object sender, EventArgs e)
        {
            if (!Directory.Exists(selectedFolder))
            {
                MessageBox.Show("Önce klasör seçmelisin!");
                return;
            }

            btnScan.Enabled = false;
            btnSelectFolder.Enabled = false;
            btnQuarantine.Enabled = false;

            suspiciousFiles.Clear();
            lstResults.Items.Clear();
            progressBar1.Value = 0;
            lblStatus.Text = "Durum / Status: Taranıyor...";

            try
            {
                string[] files = Directory.GetFiles(selectedFolder, "*.*", SearchOption.AllDirectories);
                int suspiciousCount = 0;

                for (int i = 0; i < files.Length; i++)
                {
                    string file = files[i];
                    if (i % 50 == 0) await Task.Delay(1);

                    string sha256 = ComputeSha256(file);

                    // Whitelist → temiz
                    if (!string.IsNullOrEmpty(sha256) && whitelistHashes.Contains(sha256))
                        continue;

                    // Blacklist → kesin zararlı
                    if (!string.IsNullOrEmpty(sha256) && blacklistHashes.Contains(sha256))
                    {
                        suspiciousFiles.Add(file);
                        suspiciousCount++;
                        lstResults.Items.Add("BLACKLIST / ZARARLI: " + file);
                        continue;
                    }

                    // Heuristic kontrol
                    if (IsSuspiciousFile(file))
                    {
                        suspiciousFiles.Add(file);
                        suspiciousCount++;
                        lstResults.Items.Add("ŞÜPHELİ: " + file + " | sha256=" + sha256);
                    }

                    progressBar1.Value = (int)(((i + 1) / (double)files.Length) * 100);
                }

                lblStatus.Text = $"Tarama bitti | Şüpheli: {suspiciousCount}";
                btnQuarantine.Enabled = suspiciousFiles.Count > 0;
            }
            catch (Exception ex)
            {
                MessageBox.Show("Hata: " + ex.Message);
            }
            finally
            {
                btnScan.Enabled = true;
                btnSelectFolder.Enabled = true;
            }
        }

        private bool IsSuspiciousFile(string filePath)
        {
            string ext = Path.GetExtension(filePath).ToLowerInvariant();
            string name = Path.GetFileName(filePath).ToLowerInvariant();

            bool extBad = suspiciousExtensions.Contains(ext);
            bool nameBad = suspiciousNameKeywords.Any(k => name.Contains(k));

            long size = 0;
            try { size = new FileInfo(filePath).Length; } catch { }

            bool tinyExe = (ext == ".exe" || ext == ".scr") && size > 0 && size < 30000;
            return extBad || nameBad || tinyExe;
        }

        private string ComputeSha256(string filePath)
        {
            try
            {
                using (var sha = SHA256.Create())
                using (var stream = File.OpenRead(filePath))
                {
                    byte[] hash = sha.ComputeHash(stream);
                    return BitConverter.ToString(hash).Replace("-", "").ToLowerInvariant();
                }
            }
            catch
            {
                return "";
            }
        }

        private void btnQuarantine_Click(object sender, EventArgs e)
        {
            string quarantineDir = Path.Combine(selectedFolder, "Quarantine");
            Directory.CreateDirectory(quarantineDir);

            string logPath = Path.Combine(quarantineDir, "log.txt");

            foreach (var file in suspiciousFiles.ToArray())
            {
                try
                {
                    if (!File.Exists(file)) continue;

                    string dest = Path.Combine(quarantineDir, Path.GetFileName(file));
                    File.Move(file, dest);

                    File.AppendAllText(logPath, $"MOVED: {file}\n");
                    lstResults.Items.Add("KARANTİNA: " + dest);
                }
                catch (Exception ex)
                {
                    File.AppendAllText(logPath, $"FAIL: {file} | {ex.Message}\n");
                }
            }

            suspiciousFiles.Clear();
            btnQuarantine.Enabled = false;
            lblStatus.Text = "Karantina tamamlandı";
        }
    }
}
