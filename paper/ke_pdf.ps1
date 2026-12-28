$f = Join-Path $PSScriptRoot "Paper Tugas 4 - AI Security System.docx"
$w = New-Object -ComObject Word.Application; $w.Visible = $false
try { $d = $w.Documents.Open($f, $false, $true); $d.ExportAsFixedFormat(($f -replace 'docx$','pdf'), 17); "halaman: " + $d.ComputeStatistics(2); $d.Close($false) } finally { $w.Quit() }
