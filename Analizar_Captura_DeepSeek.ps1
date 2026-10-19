# Analisis automatizado de una captura de Wireshark para la practica DeepSeek.
# Requiere Wireshark/TShark. La consulta VT es opcional y usa una clave API personal.

$ErrorActionPreference = 'Stop'

function Get-TsharkPath {
    $cmd = Get-Command 'tshark.exe' -ErrorAction SilentlyContinue
    if ($cmd) { return $cmd.Source }
    $candidate = Join-Path $env:ProgramFiles 'Wireshark\tshark.exe'
    if (Test-Path $candidate) { return $candidate }
    throw 'No encuentro tshark.exe. Comprueba que Wireshark esta instalado.'
}

function Invoke-TsharkFields {
    param(
        [Parameter(Mandatory=$true)][string]$Capture,
        [Parameter(Mandatory=$true)][string]$Filter,
        [Parameter(Mandatory=$true)][string[]]$Fields,
        [switch]$CommaSeparated
    )
    $arguments = @('-r', $Capture, '-Y', $Filter, '-T', 'fields')
    foreach ($field in $Fields) { $arguments += @('-e', $field) }
    if ($CommaSeparated) { $arguments += @('-E', 'separator=,', '-E', 'occurrence=f') }
    $result = @(& $script:TsharkPath @arguments 2>$null)
    if ($LASTEXITCODE -ne 0) { throw "TShark no pudo leer la captura o aplicar el filtro: $Filter" }
    return $result
}

function Test-PublicIPv4 {
    param([string]$IP)
    $parsed = $null
    if (-not [System.Net.IPAddress]::TryParse($IP, [ref]$parsed)) { return $false }
    if ($parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) { return $false }
    $b = $IP.Split('.') | ForEach-Object { [int]$_ }
    if ($b[0] -eq 0 -or $b[0] -eq 10 -or $b[0] -eq 127) { return $false }
    if ($b[0] -eq 169 -and $b[1] -eq 254) { return $false }
    if ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) { return $false }
    if ($b[0] -eq 192 -and $b[1] -eq 168) { return $false }
    if ($b[0] -eq 100 -and $b[1] -ge 64 -and $b[1] -le 127) { return $false }
    if ($b[0] -ge 224) { return $false }
    return $true
}

try {
    Add-Type -AssemblyName System.Windows.Forms
    $dialog = New-Object System.Windows.Forms.OpenFileDialog
    $dialog.Title = 'Selecciona la captura de Wireshark'
    $dialog.Filter = 'Capturas Wireshark (*.pcapng;*.pcap)|*.pcapng;*.pcap|Todos los archivos (*.*)|*.*'
    $dialog.Multiselect = $false
    if ($dialog.ShowDialog() -ne [System.Windows.Forms.DialogResult]::OK) {
        Write-Host 'No se selecciono ninguna captura. Fin.' -ForegroundColor Yellow
        exit
    }
    $capturePath = $dialog.FileName
    $script:TsharkPath = Get-TsharkPath

    $clientIP = Read-Host 'IP del movil capturado (pulsa Enter para usar 192.168.137.60)'
    if ([string]::IsNullOrWhiteSpace($clientIP)) { $clientIP = '192.168.137.60' }
    $parsedClient = $null
    if (-not [System.Net.IPAddress]::TryParse($clientIP, [ref]$parsedClient) -or
        $parsedClient.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw "La direccion indicada no es una IPv4 valida: $clientIP"
    }

    $baseName = [IO.Path]::GetFileNameWithoutExtension($capturePath)
    $outputPath = Join-Path ([IO.Path]::GetDirectoryName($capturePath)) ("Analisis_{0}_{1}" -f $baseName, (Get-Date -Format 'yyyyMMdd_HHmmss'))
    New-Item -ItemType Directory -Path $outputPath -Force | Out-Null
    Write-Host "Captura: $capturePath"
    Write-Host "TShark:  $script:TsharkPath"
    Write-Host "Movil:   $clientIP"
    Write-Host "Salida:  $outputPath"

    # DNS consultado por el movil.
    $dnsFilter = "dns && ip.addr == $clientIP"
    $dns = @(Invoke-TsharkFields -Capture $capturePath -Filter $dnsFilter -Fields @('dns.qry.name') |
        ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique)
    $dns | Set-Content -Path (Join-Path $outputPath 'dns_queries.txt') -Encoding UTF8

    # IP destino de paquetes IPv4 originados por el movil.
    $ipFilter = "ip.src == $clientIP && ip.dst"
    $destinations = @(Invoke-TsharkFields -Capture $capturePath -Filter $ipFilter -Fields @('ip.dst') |
        ForEach-Object { $_.Trim() } | Where-Object { $_ } | Sort-Object -Unique)
    $destinations | Set-Content -Path (Join-Path $outputPath 'dst_ips.txt') -Encoding UTF8

    # SNI y direccion destino observados en ClientHello TLS.
    $sniFilter = "ip.addr == $clientIP && tls.handshake.extensions_server_name"
    $sniRows = @(Invoke-TsharkFields -Capture $capturePath -Filter $sniFilter -Fields @('ip.dst','tls.handshake.extensions_server_name') -CommaSeparated)
    $sniData = foreach ($row in $sniRows) {
        $parts = $row -split ',', 2
        if ($parts.Count -eq 2 -and $parts[1].Trim()) {
            [PSCustomObject]@{ IPDestino=$parts[0].Trim(); SNI=$parts[1].Trim() }
        }
    }
    if ($sniData) { $sniData | Sort-Object IPDestino,SNI -Unique | Export-Csv -Path (Join-Path $outputPath 'sni_hosts.csv') -NoTypeInformation -Encoding UTF8 }
    else { 'No se encontraron nombres SNI visibles en esta captura.' | Set-Content (Join-Path $outputPath 'sni_hosts.csv') -Encoding UTF8 }

    # Geolocalizacion de IP publicas unicas. Los resultados son aproximados.
    $publicIPs = @($destinations | Where-Object { Test-PublicIPv4 $_ })
    $geoRows = foreach ($ip in $publicIPs) {
        try {
            $geo = Invoke-RestMethod -Uri ("https://ipwho.is/{0}" -f $ip) -TimeoutSec 15
            if ($geo.success) {
                [PSCustomObject]@{
                    IP=$ip; Pais=$geo.country; CodigoPais=$geo.country_code; Region=$geo.region
                    Ciudad=$geo.city; ISP=$geo.connection.isp
                }
            } else {
                [PSCustomObject]@{ IP=$ip; Pais=''; CodigoPais=''; Region=''; Ciudad=''; ISP=('Error: ' + $geo.message) }
            }
        } catch {
            [PSCustomObject]@{ IP=$ip; Pais=''; CodigoPais=''; Region=''; Ciudad=''; ISP=('Error: ' + $_.Exception.Message) }
        }
        Start-Sleep -Milliseconds 500
    }
    if ($geoRows) { $geoRows | Export-Csv -Path (Join-Path $outputPath 'geo_ips.csv') -NoTypeInformation -Encoding UTF8 }
    else { 'No se encontraron IP publicas de destino para geolocalizar.' | Set-Content (Join-Path $outputPath 'geo_ips.csv') -Encoding UTF8 }

    # VirusTotal: con clave API consulta informes; sin clave crea enlaces para comprobacion manual.
    # Las consultas API de indicadores se incorporan al conjunto de datos publico de VirusTotal.
    $vtKeySecure = Read-Host 'Clave API de VirusTotal (Enter para dejar enlaces de consulta manual)' -AsSecureString
    $vtKey = ''
    if ($vtKeySecure.Length -gt 0) {
        $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($vtKeySecure)
        try { $vtKey = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr) }
        finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
    }
    if ([string]::IsNullOrWhiteSpace($vtKey)) {
        $vtLinks = $publicIPs | ForEach-Object { "https://www.virustotal.com/gui/ip-address/$_" }
        $vtLinks | Set-Content -Path (Join-Path $outputPath 'virustotal_consulta_manual.txt') -Encoding UTF8
        Write-Host 'No se uso API. Se guardaron enlaces para revisar las IP manualmente.' -ForegroundColor Yellow
    } else {
        $vtRows = @()
        $headers = @{ 'x-apikey' = $vtKey }
        for ($i=0; $i -lt $publicIPs.Count; $i++) {
            $ip = $publicIPs[$i]
            try {
                $report = Invoke-RestMethod -Uri ("https://www.virustotal.com/api/v3/ip_addresses/{0}" -f $ip) -Headers $headers -TimeoutSec 20
                $a = $report.data.attributes
                $stats = $a.last_analysis_stats
                $lastDate = ''
                if ($a.last_analysis_date) { $lastDate = [DateTimeOffset]::FromUnixTimeSeconds([long]$a.last_analysis_date).ToLocalTime().ToString('yyyy-MM-dd HH:mm:ss') }
                $vtRows += [PSCustomObject]@{
                    IP=$ip; Maliciosos=$stats.malicious; Sospechosos=$stats.suspicious
                    Inofensivos=$stats.harmless; SinDeteccion=$stats.undetected
                    Reputacion=$a.reputation; ASN=$a.asn; Organizacion=$a.as_owner
                    Pais=$a.country; UltimoAnalisis=$lastDate
                    URL=("https://www.virustotal.com/gui/ip-address/{0}" -f $ip)
                }
            } catch {
                $vtRows += [PSCustomObject]@{ IP=$ip; Maliciosos=''; Sospechosos=''; Inofensivos=''; SinDeteccion=''; Reputacion=''; ASN=''; Organizacion=('Error: ' + $_.Exception.Message); Pais=''; UltimoAnalisis=''; URL=("https://www.virustotal.com/gui/ip-address/{0}" -f $ip) }
            }
            # La API publica permite hasta 4 solicitudes por minuto.
            if ($i -lt ($publicIPs.Count - 1)) { Start-Sleep -Seconds 16 }
        }
        if ($vtRows) { $vtRows | Export-Csv -Path (Join-Path $outputPath 'virustotal_ips.csv') -NoTypeInformation -Encoding UTF8 }
    }

    @(
        'Analisis automatizado de captura Wireshark'
        "Captura: $capturePath"
        "IP del movil: $clientIP"
        "Fecha del analisis: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')"
        "IPs destino unicas: $($destinations.Count)"
        "IPs publicas geolocalizadas/revisadas: $($publicIPs.Count)"
        'La geolocalizacion es aproximada. Las detecciones de VirusTotal son una fuente de reputacion y no prueban por si solas que una IP sea maliciosa o segura.'
        'El contenido de las sesiones TLS no se descifra con este script.'
    ) | Set-Content -Path (Join-Path $outputPath 'resumen.txt') -Encoding UTF8

    Write-Host "`nAnalisis terminado. Resultados guardados en:`n$outputPath" -ForegroundColor Green
    Read-Host 'Pulsa Enter para cerrar'
} catch {
    Write-Host "`nERROR: $($_.Exception.Message)" -ForegroundColor Red
    Read-Host 'Pulsa Enter para cerrar'
}
