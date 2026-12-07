param(
    [string]$Root = $PSScriptRoot,
    [string]$Log = (Join-Path $PSScriptRoot 'server.log'),
    [int]$Port = 8765
)

$ErrorActionPreference = 'Stop'
$listener = [System.Net.HttpListener]::new()
$listener.Prefixes.Add("http://127.0.0.1:$Port/")
$listener.Start()
"listening http://127.0.0.1:$Port/ root=$Root" | Out-File $Log

while ($listener.IsListening) {
    $context = $listener.GetContext()
    $request = $context.Request
    $response = $context.Response
    $path = $request.Url.AbsolutePath

    if ($path -eq '/warned') {
        $line = "$(Get-Date -Format o) WARNED target=$($request.QueryString['target']) score=$($request.QueryString['score'])"
        Add-Content -Path $Log -Value $line
        $response.StatusCode = 204
        $response.Close()
        continue
    }

    $file = if ($path -eq '/' -or $path -eq '/malicious.html') {
        Join-Path $Root 'malicious.html'
    } else {
        Join-Path $Root ($path.TrimStart('/'))
    }

    if (Test-Path $file) {
        $bytes = [System.IO.File]::ReadAllBytes($file)
        $response.ContentType = if ($file.EndsWith('.html')) { 'text/html; charset=utf-8' } else { 'application/octet-stream' }
        $response.ContentLength64 = $bytes.Length
        $response.OutputStream.Write($bytes, 0, $bytes.Length)
    } else {
        $response.StatusCode = 404
    }
    $response.Close()
}
