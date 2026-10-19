$entrada = "C:\Deepseek wireshark\dst_ips.txt"
$salida = "C:\Deepseek wireshark\geo_ips.csv"

$ips = Get-Content $entrada |
    ForEach-Object { $_.Trim() } |
    Where-Object { $_ } |
    Sort-Object -Unique

$resultados = foreach ($ip in $ips) {
    try {
        $r = Invoke-RestMethod -Uri "https://ipwho.is/$ip" -TimeoutSec 15

        if ($r.success) {
            [PSCustomObject]@{
                IP         = $r.ip
                Pais       = $r.country
                CodigoPais = $r.country_code
                Region     = $r.region
                Ciudad     = $r.city
                ISP        = $r.connection.isp
            }
        }
        else {
            [PSCustomObject]@{
                IP         = $ip
                Pais       = "No disponible"
                CodigoPais = ""
                Region     = ""
                Ciudad     = ""
                ISP        = $r.message
            }
        }
    }
    catch {
        [PSCustomObject]@{
            IP         = $ip
            Pais       = "Error de consulta"
            CodigoPais = ""
            Region     = ""
            Ciudad     = ""
            ISP        = $_.Exception.Message
        }
    }

    Start-Sleep -Milliseconds 500
}

$resultados | Export-Csv $salida -NoTypeInformation -Encoding utf8
$resultados | Format-Table -AutoSize

Write-Host "CSV guardado en: $salida"