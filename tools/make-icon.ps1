# Creates assets\app.ico (speech bubble, 16-256 px, PNG-compressed icon entries)
param([string]$Out = (Join-Path $PSScriptRoot '..\assets\app.ico'))
Add-Type -AssemblyName System.Drawing
$sizes = 16, 24, 32, 48, 64, 128, 256
$pngs = foreach ($s in $sizes) {
    $bmp = New-Object System.Drawing.Bitmap $s, $s
    $g = [System.Drawing.Graphics]::FromImage($bmp)
    $g.SmoothingMode = 'AntiAlias'
    $f = $s / 32.0
    $p = New-Object System.Drawing.Drawing2D.GraphicsPath
    $r = 6 * $f; $d = 2 * $r; $L = 1 * $f; $T = 3 * $f; $R = 29 * $f; $B = 23 * $f
    $p.AddArc($L, $T, $d, $d, 180, 90); $p.AddArc($R - $d, $T, $d, $d, 270, 90); $p.AddArc($R - $d, $B - $d, $d, $d, 0, 90)
    $p.AddLine($L + 13 * $f, $B, $L + 6 * $f, $B + 7 * $f); $p.AddLine($L + 6 * $f, $B + 7 * $f, $L + 7 * $f, $B)
    $p.AddArc($L, $B - $d, $d, $d, 90, 90); $p.CloseFigure()
    $g.FillPath((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(0x1E, 0x4F, 0x9A))), $p)
    $pen = New-Object System.Drawing.Pen ([System.Drawing.Color]::White), ([Math]::Max(1.2, 2.4 * $f))
    $g.DrawLine($pen, 7 * $f, 10 * $f, 23 * $f, 10 * $f); $g.DrawLine($pen, 7 * $f, 16 * $f, 18 * $f, 16 * $f)
    $g.FillEllipse((New-Object System.Drawing.SolidBrush ([System.Drawing.Color]::FromArgb(0xE8, 0x6A, 0x10))), 20 * $f, 19 * $f, 11 * $f, 11 * $f)
    $g.Dispose()
    $ms = New-Object System.IO.MemoryStream; $bmp.Save($ms, [System.Drawing.Imaging.ImageFormat]::Png); $bmp.Dispose()
    , $ms.ToArray()
}
$fs = [System.IO.File]::Create($Out); $w = New-Object System.IO.BinaryWriter $fs
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $s = $sizes[$i]; $b = if ($s -ge 256) { 0 } else { $s }
    $w.Write([byte]$b); $w.Write([byte]$b); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$pngs[$i].Length); $w.Write([uint32]$offset)
    $offset += $pngs[$i].Length
}
foreach ($png in $pngs) { $w.Write($png) }
$w.Close()
Write-Output "written: $Out"
