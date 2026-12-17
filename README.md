![Ipgeo · Mapa mundial ASCII con siete conexiones animadas entre seis direcciones IP de ejemplo](./ipgeo.svg)

# Ipgeo · Análisis de capturas de red

Ipgeo usa PowerShell y TShark para resumir las conexiones de un dispositivo a partir de una captura de Wireshark. Permite comparar las consultas DNS, las direcciones IP de destino y los nombres de servidor visibles en TLS.

> [!IMPORTANT]
> Usa solo capturas propias o autorizadas. La geolocalización envía direcciones IP a **ipwho.is**. La consulta opcional a **VirusTotal** también comparte las IP consultadas. Revisa antes si puedes compartir esos datos y mantén las capturas, los informes y las claves fuera del repositorio.

## Analizar una captura

1. En Windows, instala Wireshark con TShark. Comprueba que `tshark.exe` está en el PATH o en la carpeta de instalación de Wireshark en Archivos de programa.
2. Abre PowerShell en la carpeta del repositorio y ejecuta el script principal.

   ```powershell
   .\Analizar_Captura_DeepSeek.ps1
   ```

3. Selecciona un archivo `.pcapng` o `.pcap` e indica la IP que tenía el dispositivo durante la captura. Usa el valor predeterminado solo si coincide.
4. Busca la carpeta `Analisis_<captura>_<fecha>_<hora>` junto al archivo original.

## Interpretar los resultados

| Archivo | Contenido |
| --- | --- |
| `dns_queries.txt` | Nombres consultados por DNS. |
| `dst_ips.txt` | Direcciones IP de destino observadas. |
| `sni_hosts.csv` | Relación entre IP y nombre de servidor cuando el SNI es visible. |
| `geo_ips.csv` | Geolocalización aproximada de las IP públicas. |
| `virustotal_consulta_manual.txt` | Enlaces para consultar la reputación de las IP sin clave de API. |
| `virustotal_ips.csv` | Resultados de la API de VirusTotal cuando hay datos disponibles. |

Si los resultados están vacíos, comprueba primero la IP del dispositivo. El cifrado puede ocultar los nombres consultados. La ubicación de un servidor puede corresponder a una red de distribución de contenido y las detecciones de reputación requieren contexto.

## Si ya tienes una lista de IP

`Geolocalizacion.ps1` funciona por separado. Lee `dst_ips.txt` y escribe `geo_ips.csv` en `C:\Deepseek wireshark\`. Antes de ejecutarlo, revisa las rutas de `$entrada` y `$salida` y conserva una copia de cualquier informe anterior que quieras mantener.
