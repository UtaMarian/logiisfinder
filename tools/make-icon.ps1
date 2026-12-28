# Draws src\IISLogFinder.App\app.ico from the logo in Themes\Icons.xaml. Run it again after changing the logo.
# -Preview also writes one large PNG with every size.
param([string]$Preview)
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName PresentationCore, PresentationFramework, WindowsBase
$app = Join-Path (Split-Path $PSScriptRoot) 'src\IISLogFinder.App'
$res = [Windows.Markup.XamlReader]::Parse([IO.File]::ReadAllText("$app\Themes\Icons.xaml"))

function Get-Bitmap([int]$Size) {
    $key = if ($Size -le 24) { 'LogoSmall' } else { 'Logo' }
    $v = New-Object Windows.Media.DrawingVisual
    $d = $v.RenderOpen(); $d.DrawImage($res[$key], (New-Object Windows.Rect 0, 0, $Size, $Size)); $d.Close()
    $b = New-Object Windows.Media.Imaging.RenderTargetBitmap $Size, $Size, 96, 96, ([Windows.Media.PixelFormats]::Pbgra32)
    $b.Render($v); $b
}

$images = foreach ($size in 16, 20, 24, 32, 40, 48, 64, 128, 256) {
    $bmp = Get-Bitmap $size
    $ms = New-Object IO.MemoryStream
    if ($size -eq 256) {
        $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder
        $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($bmp)); $enc.Save($ms)
    }
    else {
        # Plain bitmaps below 256 pixels, which every Windows program can read: bottom row first, then an empty mask.
        $src = New-Object Windows.Media.Imaging.FormatConvertedBitmap $bmp, ([Windows.Media.PixelFormats]::Bgra32), $null, 0
        $px = New-Object byte[] ($size * $size * 4); $src.CopyPixels($px, $size * 4, 0)
        $w = New-Object IO.BinaryWriter $ms
        $w.Write([int]40); $w.Write([int]$size); $w.Write([int]($size * 2)); $w.Write([int16]1); $w.Write([int16]32)
        foreach ($n in 0, ($size * $size * 4), 0, 0, 0, 0) { $w.Write([int]$n) }
        for ($y = $size - 1; $y -ge 0; $y--) { $w.Write($px, $y * $size * 4, $size * 4) }
        $w.Write((New-Object byte[] ([int][math]::Ceiling($size / 32) * 4 * $size)))
    }
    [pscustomobject]@{ Size = $size; Data = $ms.ToArray() }
}

$out = New-Object IO.MemoryStream
$w = New-Object IO.BinaryWriter $out
$w.Write([int16]0); $w.Write([int16]1); $w.Write([int16]$images.Count)
$offset = 6 + 16 * $images.Count
foreach ($i in $images) {
    $s = [byte]($i.Size % 256)
    $w.Write($s); $w.Write($s); $w.Write([int16]0); $w.Write([int16]1); $w.Write([int16]32); $w.Write([int]$i.Data.Length); $w.Write([int]$offset)
    $offset += $i.Data.Length
}
foreach ($i in $images) { $w.Write([byte[]]$i.Data) }
[IO.File]::WriteAllBytes("$app\app.ico", $out.ToArray())

if ($Preview) {
    $v = New-Object Windows.Media.DrawingVisual; $d = $v.RenderOpen(); $x = 10
    $d.DrawRectangle([Windows.Media.Brushes]::White, $null, (New-Object Windows.Rect 0, 0, 760, 276))
    foreach ($i in $images) { $d.DrawImage((Get-Bitmap $i.Size), (New-Object Windows.Rect $x, 10, $i.Size, $i.Size)); $x += $i.Size + 12 }
    $d.Close()
    $b = New-Object Windows.Media.Imaging.RenderTargetBitmap 760, 276, 96, 96, ([Windows.Media.PixelFormats]::Pbgra32); $b.Render($v)
    $enc = New-Object Windows.Media.Imaging.PngBitmapEncoder; $enc.Frames.Add([Windows.Media.Imaging.BitmapFrame]::Create($b))
    $f = [IO.File]::Create($Preview); $enc.Save($f); $f.Close()
}
