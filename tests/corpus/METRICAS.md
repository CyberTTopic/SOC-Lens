# Métricas del corpus de verificación

Versión del corpus: 1.0 + 1.0-comandos + 1.0-firewall-sintetico + 1.0-tranco-top1000 + 1.0-tranco-top1000-dominio + 1.0-ip-benignas-minimo + 1.0-misp-circl-urls + 1.0-misp-circl-dominios-ips · Regla de alerta: puntuación >= 20 (sandbox: al menos una regla) · Fecha: 2026-12-09

Ver tests/corpus/*.json: cada archivo declara su origen y su nota.

| Módulo · origen | Casos | VP | FP | VN | FN | Precisión | Recall | Exactitud |
|---|---|---|---|---|---|---|---|---|
| url · escritos por el proyecto | 10 | 5 | 0 | 5 | 0 | 100% | 100% | 100% |
| correo · escritos por el proyecto | 3 | 1 | 0 | 1 | 1 | 100% | 50% | 67% |
| archivo · escritos por el proyecto | 3 | 1 | 0 | 2 | 0 | 100% | 100% | 100% |
| sandbox · escritos por el proyecto | 4 | 2 | 0 | 2 | 0 | 100% | 100% | 100% |
| firewall · escritos por el proyecto | 5 | 2 | 0 | 2 | 1 | 100% | 67% | 80% |
| sandbox · redactados por el proyecto (MITRE y docs) | 20 | 10 | 1 | 9 | 0 | 91% | 100% | 95% |
| firewall · sintético (generador) | 13 | 4 | 0 | 7 | 2 | 100% | 67% | 85% |
| url · Tranco top 1.000 (benignos por popularidad) | 1000 | 0 | 26 | 974 | 0 | 0% | n/a | 97% |
| dominio · Tranco top 1.000 como dominio (benignos) | 1000 | 0 | 26 | 974 | 0 | 0% | n/a | 97% |
| dominio · resolutores DNS públicos (benignos, muestra mínima) | 4 | 0 | 4 | 0 | 0 | 0% | n/a | 0% |
| url · MISP CIRCL OSINT (maliciosos, TLP:CLEAR/WHITE) | 1000 | 255 | 0 | 0 | 745 | 100% | 26% | 26% |
| dominio · MISP CIRCL OSINT (maliciosos, TLP:CLEAR/WHITE) | 1000 | 235 | 0 | 0 | 765 | 100% | 24% | 24% |
| **Total** | 62 | 25 | 5 | 28 | 4 | 83% | 86% | 85% |

## Casos

| ID | Módulo | Esperado | Obtenido | Puntos | Nota |
|---|---|---|---|---|---|
| URL-01 | url | limpio | limpio | 0 |  |
| URL-02 | url | limpio | limpio | 0 |  |
| URL-03 | url | limpio | limpio | 0 |  |
| URL-04 | url | limpio | limpio | 0 |  |
| URL-05 | url | limpio | limpio | 0 |  |
| URL-06 | url | alerta | alerta | 39 | HTTP con IP directa |
| URL-07 | url | alerta | alerta | 40 | esquema javascript |
| URL-08 | url | alerta | alerta | 25 | punycode |
| URL-09 | url | alerta | alerta | 50 | arroba antes del host |
| URL-10 | url | alerta | alerta | 20 | HTTP y muchos subdominios |
| MAIL-01 | correo | limpio | limpio | 0 |  |
| MAIL-02 | correo | alerta | alerta | 95 |  |
| MAIL-03 | correo | alerta | limpio | 8 | sin resultados de autenticación |
| ARC-01 | archivo | limpio | limpio | 0 |  |
| ARC-02 | archivo | limpio | limpio | 0 |  |
| ARC-03 | archivo | alerta | alerta | 30 | doble extensión con cabecera de ejecutable |
| CMD-01 | sandbox | limpio | limpio | 0 |  |
| CMD-02 | sandbox | limpio | limpio | 0 |  |
| CMD-03 | sandbox | alerta | alerta | 1 | borrado recursivo de la raíz |
| CMD-04 | sandbox | alerta | alerta | 1 | PowerShell codificado y oculto |
| FW-01 | firewall | limpio | limpio | 0 |  |
| FW-02 | firewall | limpio | limpio | 0 | DNS a resolutor público que la organización declara legítimo |
| FW-03 | firewall | alerta | alerta | 25 | DNS a resolutor externo no declarado |
| FW-04 | firewall | alerta | alerta | 30 | salida de más de 50 MB |
| FW-05 | firewall | alerta | limpio | 15 | barrido de destinos desde un origen externo |
| CM-MAL-01 | sandbox | alerta | alerta | 1 |  |
| CM-MAL-02 | sandbox | alerta | alerta | 2 |  |
| CM-MAL-03 | sandbox | alerta | alerta | 1 |  |
| CM-MAL-04 | sandbox | alerta | alerta | 1 |  |
| CM-MAL-05 | sandbox | alerta | alerta | 1 |  |
| CM-MAL-06 | sandbox | alerta | alerta | 1 |  |
| CM-MAL-07 | sandbox | alerta | alerta | 1 |  |
| CM-MAL-08 | sandbox | alerta | alerta | 1 |  |
| CM-MAL-09 | sandbox | alerta | alerta | 1 |  |
| CM-MAL-10 | sandbox | alerta | alerta | 1 |  |
| CM-BEN-01 | sandbox | limpio | limpio | 0 |  |
| CM-BEN-02 | sandbox | limpio | limpio | 0 |  |
| CM-BEN-03 | sandbox | limpio | limpio | 0 |  |
| CM-BEN-04 | sandbox | limpio | limpio | 0 |  |
| CM-BEN-05 | sandbox | limpio | limpio | 0 |  |
| CM-BEN-06 | sandbox | limpio | limpio | 0 |  |
| CM-BEN-07 | sandbox | limpio | limpio | 0 |  |
| CM-BEN-08 | sandbox | limpio | alerta | 1 |  |
| CM-BEN-09 | sandbox | limpio | limpio | 0 |  |
| CM-BEN-10 | sandbox | limpio | limpio | 0 |  |
| FWB-01 | firewall | limpio | limpio | 0 | navegación web: pocas conexiones pequeñas a un mismo sitio |
| FWB-02 | firewall | limpio | limpio | 0 | DNS a resolutor interno (IP privada): no es DNS externo |
| FWB-03 | firewall | limpio | limpio | 0 | respaldo interno de 900 MB hacia otra IP privada: no es salida externa |
| FWB-04 | firewall | limpio | limpio | 0 | DNS a resolutor público que la organización declara legítimo |
| FWB-05 | firewall | limpio | limpio | 0 | salida de 40 MB, por debajo del umbral de 50 MB |
| FWB-06 | firewall | limpio | limpio | 0 | frontera: 29 conexiones repetidas, por debajo de 30 |
| FWB-07 | firewall | limpio | limpio | 0 | barrido de 19 destinos, por debajo de 20 |
| FWA-01 | firewall | alerta | alerta | 30 | salida de 60 MB hacia un destino externo |
| FWA-02 | firewall | alerta | alerta | 25 | DNS a resolutor externo no declarado |
| FWA-03 | firewall | alerta | alerta | 20 | frontera: 30 conexiones repetidas permitidas a un destino externo en puerto no estándar |
| FWA-04 | firewall | alerta | alerta | 25 | cambio de configuración registrado en el log |
| FWA-05 | firewall | alerta | limpio | 15 | barrido de 22 destinos desde un origen externo (puntuación 15: sin alerta con umbral 20) |
| FWA-06 | firewall | alerta | limpio | 10 | 120 denegaciones desde un origen (puntuación 10: sin alerta con umbral 20) |
| TR-0001 | url | limpio | limpio | 0 | Tranco, puesto 1 |
| TR-0002 | url | limpio | limpio | 0 | Tranco, puesto 2 |
| TR-0003 | url | limpio | limpio | 0 | Tranco, puesto 3 |
| TR-0004 | url | limpio | limpio | 0 | Tranco, puesto 4 |
| TR-0005 | url | limpio | limpio | 0 | Tranco, puesto 5 |
| TR-0006 | url | limpio | limpio | 0 | Tranco, puesto 6 |
| TR-0007 | url | limpio | limpio | 0 | Tranco, puesto 7 |
| TR-0008 | url | limpio | limpio | 0 | Tranco, puesto 8 |
| TR-0009 | url | limpio | limpio | 0 | Tranco, puesto 9 |
| TR-0010 | url | limpio | limpio | 0 | Tranco, puesto 10 |
| TR-0011 | url | limpio | limpio | 0 | Tranco, puesto 11 |
| TR-0012 | url | limpio | limpio | 0 | Tranco, puesto 12 |
| TR-0013 | url | limpio | limpio | 0 | Tranco, puesto 13 |
| TR-0014 | url | limpio | limpio | 0 | Tranco, puesto 14 |
| TR-0015 | url | limpio | limpio | 0 | Tranco, puesto 15 |
| TR-0016 | url | limpio | limpio | 0 | Tranco, puesto 16 |
| TR-0017 | url | limpio | limpio | 0 | Tranco, puesto 17 |
| TR-0018 | url | limpio | limpio | 0 | Tranco, puesto 18 |
| TR-0019 | url | limpio | limpio | 0 | Tranco, puesto 19 |
| TR-0020 | url | limpio | limpio | 0 | Tranco, puesto 20 |
| TR-0021 | url | limpio | limpio | 0 | Tranco, puesto 21 |
| TR-0022 | url | limpio | limpio | 0 | Tranco, puesto 22 |
| TR-0023 | url | limpio | alerta | 30 | Tranco, puesto 23 |
| TR-0024 | url | limpio | alerta | 30 | Tranco, puesto 24 |
| TR-0025 | url | limpio | limpio | 0 | Tranco, puesto 25 |
| TR-0026 | url | limpio | limpio | 0 | Tranco, puesto 26 |
| TR-0027 | url | limpio | limpio | 0 | Tranco, puesto 27 |
| TR-0028 | url | limpio | limpio | 0 | Tranco, puesto 28 |
| TR-0029 | url | limpio | limpio | 0 | Tranco, puesto 29 |
| TR-0030 | url | limpio | limpio | 0 | Tranco, puesto 30 |
| TR-0031 | url | limpio | limpio | 0 | Tranco, puesto 31 |
| TR-0032 | url | limpio | limpio | 0 | Tranco, puesto 32 |
| TR-0033 | url | limpio | limpio | 0 | Tranco, puesto 33 |
| TR-0034 | url | limpio | limpio | 0 | Tranco, puesto 34 |
| TR-0035 | url | limpio | limpio | 0 | Tranco, puesto 35 |
| TR-0036 | url | limpio | limpio | 0 | Tranco, puesto 36 |
| TR-0037 | url | limpio | alerta | 30 | Tranco, puesto 37 |
| TR-0038 | url | limpio | limpio | 0 | Tranco, puesto 38 |
| TR-0039 | url | limpio | limpio | 0 | Tranco, puesto 39 |
| TR-0040 | url | limpio | limpio | 0 | Tranco, puesto 40 |
| TR-0041 | url | limpio | limpio | 0 | Tranco, puesto 41 |
| TR-0042 | url | limpio | limpio | 0 | Tranco, puesto 42 |
| TR-0043 | url | limpio | alerta | 30 | Tranco, puesto 43 |
| TR-0044 | url | limpio | limpio | 0 | Tranco, puesto 44 |
| TR-0045 | url | limpio | limpio | 0 | Tranco, puesto 45 |
| TR-0046 | url | limpio | limpio | 0 | Tranco, puesto 46 |
| TR-0047 | url | limpio | limpio | 0 | Tranco, puesto 47 |
| TR-0048 | url | limpio | limpio | 0 | Tranco, puesto 48 |
| TR-0049 | url | limpio | limpio | 0 | Tranco, puesto 49 |
| TR-0050 | url | limpio | limpio | 0 | Tranco, puesto 50 |
| TR-0051 | url | limpio | limpio | 0 | Tranco, puesto 51 |
| TR-0052 | url | limpio | alerta | 30 | Tranco, puesto 52 |
| TR-0053 | url | limpio | limpio | 0 | Tranco, puesto 53 |
| TR-0054 | url | limpio | limpio | 0 | Tranco, puesto 54 |
| TR-0055 | url | limpio | limpio | 0 | Tranco, puesto 55 |
| TR-0056 | url | limpio | limpio | 0 | Tranco, puesto 56 |
| TR-0057 | url | limpio | limpio | 12 | Tranco, puesto 57 |
| TR-0058 | url | limpio | limpio | 0 | Tranco, puesto 58 |
| TR-0059 | url | limpio | limpio | 0 | Tranco, puesto 59 |
| TR-0060 | url | limpio | limpio | 0 | Tranco, puesto 60 |
| TR-0061 | url | limpio | limpio | 0 | Tranco, puesto 61 |
| TR-0062 | url | limpio | limpio | 0 | Tranco, puesto 62 |
| TR-0063 | url | limpio | limpio | 0 | Tranco, puesto 63 |
| TR-0064 | url | limpio | limpio | 0 | Tranco, puesto 64 |
| TR-0065 | url | limpio | limpio | 0 | Tranco, puesto 65 |
| TR-0066 | url | limpio | limpio | 0 | Tranco, puesto 66 |
| TR-0067 | url | limpio | limpio | 0 | Tranco, puesto 67 |
| TR-0068 | url | limpio | limpio | 0 | Tranco, puesto 68 |
| TR-0069 | url | limpio | alerta | 30 | Tranco, puesto 69 |
| TR-0070 | url | limpio | limpio | 0 | Tranco, puesto 70 |
| TR-0071 | url | limpio | limpio | 0 | Tranco, puesto 71 |
| TR-0072 | url | limpio | limpio | 0 | Tranco, puesto 72 |
| TR-0073 | url | limpio | limpio | 0 | Tranco, puesto 73 |
| TR-0074 | url | limpio | limpio | 0 | Tranco, puesto 74 |
| TR-0075 | url | limpio | limpio | 0 | Tranco, puesto 75 |
| TR-0076 | url | limpio | limpio | 0 | Tranco, puesto 76 |
| TR-0077 | url | limpio | limpio | 0 | Tranco, puesto 77 |
| TR-0078 | url | limpio | alerta | 30 | Tranco, puesto 78 |
| TR-0079 | url | limpio | limpio | 0 | Tranco, puesto 79 |
| TR-0080 | url | limpio | limpio | 0 | Tranco, puesto 80 |
| TR-0081 | url | limpio | limpio | 0 | Tranco, puesto 81 |
| TR-0082 | url | limpio | limpio | 0 | Tranco, puesto 82 |
| TR-0083 | url | limpio | limpio | 0 | Tranco, puesto 83 |
| TR-0084 | url | limpio | limpio | 0 | Tranco, puesto 84 |
| TR-0085 | url | limpio | limpio | 0 | Tranco, puesto 85 |
| TR-0086 | url | limpio | limpio | 0 | Tranco, puesto 86 |
| TR-0087 | url | limpio | limpio | 0 | Tranco, puesto 87 |
| TR-0088 | url | limpio | limpio | 0 | Tranco, puesto 88 |
| TR-0089 | url | limpio | limpio | 0 | Tranco, puesto 89 |
| TR-0090 | url | limpio | limpio | 0 | Tranco, puesto 90 |
| TR-0091 | url | limpio | limpio | 0 | Tranco, puesto 91 |
| TR-0092 | url | limpio | limpio | 0 | Tranco, puesto 92 |
| TR-0093 | url | limpio | limpio | 0 | Tranco, puesto 93 |
| TR-0094 | url | limpio | limpio | 0 | Tranco, puesto 94 |
| TR-0095 | url | limpio | limpio | 0 | Tranco, puesto 95 |
| TR-0096 | url | limpio | limpio | 0 | Tranco, puesto 96 |
| TR-0097 | url | limpio | limpio | 0 | Tranco, puesto 97 |
| TR-0098 | url | limpio | limpio | 0 | Tranco, puesto 98 |
| TR-0099 | url | limpio | limpio | 0 | Tranco, puesto 99 |
| TR-0100 | url | limpio | limpio | 0 | Tranco, puesto 100 |
| TR-0101 | url | limpio | limpio | 0 | Tranco, puesto 101 |
| TR-0102 | url | limpio | limpio | 0 | Tranco, puesto 102 |
| TR-0103 | url | limpio | limpio | 0 | Tranco, puesto 103 |
| TR-0104 | url | limpio | limpio | 0 | Tranco, puesto 104 |
| TR-0105 | url | limpio | limpio | 0 | Tranco, puesto 105 |
| TR-0106 | url | limpio | limpio | 0 | Tranco, puesto 106 |
| TR-0107 | url | limpio | limpio | 0 | Tranco, puesto 107 |
| TR-0108 | url | limpio | limpio | 0 | Tranco, puesto 108 |
| TR-0109 | url | limpio | limpio | 0 | Tranco, puesto 109 |
| TR-0110 | url | limpio | limpio | 0 | Tranco, puesto 110 |
| TR-0111 | url | limpio | limpio | 0 | Tranco, puesto 111 |
| TR-0112 | url | limpio | limpio | 0 | Tranco, puesto 112 |
| TR-0113 | url | limpio | limpio | 0 | Tranco, puesto 113 |
| TR-0114 | url | limpio | limpio | 0 | Tranco, puesto 114 |
| TR-0115 | url | limpio | limpio | 0 | Tranco, puesto 115 |
| TR-0116 | url | limpio | limpio | 0 | Tranco, puesto 116 |
| TR-0117 | url | limpio | limpio | 0 | Tranco, puesto 117 |
| TR-0118 | url | limpio | limpio | 12 | Tranco, puesto 118 |
| TR-0119 | url | limpio | limpio | 0 | Tranco, puesto 119 |
| TR-0120 | url | limpio | limpio | 0 | Tranco, puesto 120 |
| TR-0121 | url | limpio | limpio | 0 | Tranco, puesto 121 |
| TR-0122 | url | limpio | limpio | 0 | Tranco, puesto 122 |
| TR-0123 | url | limpio | limpio | 0 | Tranco, puesto 123 |
| TR-0124 | url | limpio | limpio | 0 | Tranco, puesto 124 |
| TR-0125 | url | limpio | limpio | 0 | Tranco, puesto 125 |
| TR-0126 | url | limpio | limpio | 0 | Tranco, puesto 126 |
| TR-0127 | url | limpio | limpio | 0 | Tranco, puesto 127 |
| TR-0128 | url | limpio | limpio | 0 | Tranco, puesto 128 |
| TR-0129 | url | limpio | limpio | 0 | Tranco, puesto 129 |
| TR-0130 | url | limpio | limpio | 0 | Tranco, puesto 130 |
| TR-0131 | url | limpio | limpio | 0 | Tranco, puesto 131 |
| TR-0132 | url | limpio | limpio | 0 | Tranco, puesto 132 |
| TR-0133 | url | limpio | limpio | 0 | Tranco, puesto 133 |
| TR-0134 | url | limpio | limpio | 0 | Tranco, puesto 134 |
| TR-0135 | url | limpio | limpio | 0 | Tranco, puesto 135 |
| TR-0136 | url | limpio | limpio | 0 | Tranco, puesto 136 |
| TR-0137 | url | limpio | limpio | 0 | Tranco, puesto 137 |
| TR-0138 | url | limpio | limpio | 0 | Tranco, puesto 138 |
| TR-0139 | url | limpio | limpio | 0 | Tranco, puesto 139 |
| TR-0140 | url | limpio | limpio | 0 | Tranco, puesto 140 |
| TR-0141 | url | limpio | limpio | 0 | Tranco, puesto 141 |
| TR-0142 | url | limpio | limpio | 0 | Tranco, puesto 142 |
| TR-0143 | url | limpio | limpio | 0 | Tranco, puesto 143 |
| TR-0144 | url | limpio | alerta | 30 | Tranco, puesto 144 |
| TR-0145 | url | limpio | limpio | 0 | Tranco, puesto 145 |
| TR-0146 | url | limpio | limpio | 0 | Tranco, puesto 146 |
| TR-0147 | url | limpio | limpio | 0 | Tranco, puesto 147 |
| TR-0148 | url | limpio | limpio | 0 | Tranco, puesto 148 |
| TR-0149 | url | limpio | limpio | 0 | Tranco, puesto 149 |
| TR-0150 | url | limpio | limpio | 0 | Tranco, puesto 150 |
| TR-0151 | url | limpio | limpio | 0 | Tranco, puesto 151 |
| TR-0152 | url | limpio | limpio | 0 | Tranco, puesto 152 |
| TR-0153 | url | limpio | limpio | 0 | Tranco, puesto 153 |
| TR-0154 | url | limpio | limpio | 0 | Tranco, puesto 154 |
| TR-0155 | url | limpio | limpio | 0 | Tranco, puesto 155 |
| TR-0156 | url | limpio | limpio | 0 | Tranco, puesto 156 |
| TR-0157 | url | limpio | limpio | 0 | Tranco, puesto 157 |
| TR-0158 | url | limpio | limpio | 0 | Tranco, puesto 158 |
| TR-0159 | url | limpio | limpio | 0 | Tranco, puesto 159 |
| TR-0160 | url | limpio | limpio | 0 | Tranco, puesto 160 |
| TR-0161 | url | limpio | limpio | 0 | Tranco, puesto 161 |
| TR-0162 | url | limpio | limpio | 0 | Tranco, puesto 162 |
| TR-0163 | url | limpio | limpio | 0 | Tranco, puesto 163 |
| TR-0164 | url | limpio | limpio | 0 | Tranco, puesto 164 |
| TR-0165 | url | limpio | limpio | 0 | Tranco, puesto 165 |
| TR-0166 | url | limpio | limpio | 0 | Tranco, puesto 166 |
| TR-0167 | url | limpio | limpio | 0 | Tranco, puesto 167 |
| TR-0168 | url | limpio | limpio | 0 | Tranco, puesto 168 |
| TR-0169 | url | limpio | limpio | 0 | Tranco, puesto 169 |
| TR-0170 | url | limpio | limpio | 0 | Tranco, puesto 170 |
| TR-0171 | url | limpio | limpio | 0 | Tranco, puesto 171 |
| TR-0172 | url | limpio | limpio | 0 | Tranco, puesto 172 |
| TR-0173 | url | limpio | limpio | 0 | Tranco, puesto 173 |
| TR-0174 | url | limpio | limpio | 0 | Tranco, puesto 174 |
| TR-0175 | url | limpio | alerta | 30 | Tranco, puesto 175 |
| TR-0176 | url | limpio | limpio | 0 | Tranco, puesto 176 |
| TR-0177 | url | limpio | limpio | 0 | Tranco, puesto 177 |
| TR-0178 | url | limpio | limpio | 0 | Tranco, puesto 178 |
| TR-0179 | url | limpio | limpio | 0 | Tranco, puesto 179 |
| TR-0180 | url | limpio | limpio | 0 | Tranco, puesto 180 |
| TR-0181 | url | limpio | limpio | 0 | Tranco, puesto 181 |
| TR-0182 | url | limpio | limpio | 0 | Tranco, puesto 182 |
| TR-0183 | url | limpio | limpio | 0 | Tranco, puesto 183 |
| TR-0184 | url | limpio | limpio | 0 | Tranco, puesto 184 |
| TR-0185 | url | limpio | limpio | 0 | Tranco, puesto 185 |
| TR-0186 | url | limpio | limpio | 0 | Tranco, puesto 186 |
| TR-0187 | url | limpio | alerta | 30 | Tranco, puesto 187 |
| TR-0188 | url | limpio | limpio | 0 | Tranco, puesto 188 |
| TR-0189 | url | limpio | limpio | 0 | Tranco, puesto 189 |
| TR-0190 | url | limpio | limpio | 0 | Tranco, puesto 190 |
| TR-0191 | url | limpio | limpio | 0 | Tranco, puesto 191 |
| TR-0192 | url | limpio | limpio | 0 | Tranco, puesto 192 |
| TR-0193 | url | limpio | limpio | 0 | Tranco, puesto 193 |
| TR-0194 | url | limpio | limpio | 0 | Tranco, puesto 194 |
| TR-0195 | url | limpio | limpio | 0 | Tranco, puesto 195 |
| TR-0196 | url | limpio | limpio | 0 | Tranco, puesto 196 |
| TR-0197 | url | limpio | limpio | 0 | Tranco, puesto 197 |
| TR-0198 | url | limpio | limpio | 0 | Tranco, puesto 198 |
| TR-0199 | url | limpio | limpio | 0 | Tranco, puesto 199 |
| TR-0200 | url | limpio | limpio | 0 | Tranco, puesto 200 |
| TR-0201 | url | limpio | limpio | 0 | Tranco, puesto 201 |
| TR-0202 | url | limpio | limpio | 0 | Tranco, puesto 202 |
| TR-0203 | url | limpio | limpio | 0 | Tranco, puesto 203 |
| TR-0204 | url | limpio | limpio | 0 | Tranco, puesto 204 |
| TR-0205 | url | limpio | limpio | 0 | Tranco, puesto 205 |
| TR-0206 | url | limpio | limpio | 0 | Tranco, puesto 206 |
| TR-0207 | url | limpio | limpio | 0 | Tranco, puesto 207 |
| TR-0208 | url | limpio | limpio | 0 | Tranco, puesto 208 |
| TR-0209 | url | limpio | limpio | 0 | Tranco, puesto 209 |
| TR-0210 | url | limpio | limpio | 0 | Tranco, puesto 210 |
| TR-0211 | url | limpio | limpio | 0 | Tranco, puesto 211 |
| TR-0212 | url | limpio | limpio | 0 | Tranco, puesto 212 |
| TR-0213 | url | limpio | limpio | 0 | Tranco, puesto 213 |
| TR-0214 | url | limpio | limpio | 0 | Tranco, puesto 214 |
| TR-0215 | url | limpio | limpio | 0 | Tranco, puesto 215 |
| TR-0216 | url | limpio | limpio | 0 | Tranco, puesto 216 |
| TR-0217 | url | limpio | limpio | 0 | Tranco, puesto 217 |
| TR-0218 | url | limpio | limpio | 0 | Tranco, puesto 218 |
| TR-0219 | url | limpio | limpio | 0 | Tranco, puesto 219 |
| TR-0220 | url | limpio | limpio | 0 | Tranco, puesto 220 |
| TR-0221 | url | limpio | limpio | 0 | Tranco, puesto 221 |
| TR-0222 | url | limpio | limpio | 0 | Tranco, puesto 222 |
| TR-0223 | url | limpio | alerta | 30 | Tranco, puesto 223 |
| TR-0224 | url | limpio | limpio | 0 | Tranco, puesto 224 |
| TR-0225 | url | limpio | alerta | 30 | Tranco, puesto 225 |
| TR-0226 | url | limpio | limpio | 0 | Tranco, puesto 226 |
| TR-0227 | url | limpio | limpio | 0 | Tranco, puesto 227 |
| TR-0228 | url | limpio | limpio | 0 | Tranco, puesto 228 |
| TR-0229 | url | limpio | limpio | 0 | Tranco, puesto 229 |
| TR-0230 | url | limpio | limpio | 0 | Tranco, puesto 230 |
| TR-0231 | url | limpio | limpio | 0 | Tranco, puesto 231 |
| TR-0232 | url | limpio | limpio | 0 | Tranco, puesto 232 |
| TR-0233 | url | limpio | limpio | 0 | Tranco, puesto 233 |
| TR-0234 | url | limpio | limpio | 0 | Tranco, puesto 234 |
| TR-0235 | url | limpio | limpio | 0 | Tranco, puesto 235 |
| TR-0236 | url | limpio | limpio | 0 | Tranco, puesto 236 |
| TR-0237 | url | limpio | limpio | 0 | Tranco, puesto 237 |
| TR-0238 | url | limpio | limpio | 0 | Tranco, puesto 238 |
| TR-0239 | url | limpio | limpio | 0 | Tranco, puesto 239 |
| TR-0240 | url | limpio | limpio | 0 | Tranco, puesto 240 |
| TR-0241 | url | limpio | limpio | 0 | Tranco, puesto 241 |
| TR-0242 | url | limpio | limpio | 0 | Tranco, puesto 242 |
| TR-0243 | url | limpio | alerta | 30 | Tranco, puesto 243 |
| TR-0244 | url | limpio | limpio | 0 | Tranco, puesto 244 |
| TR-0245 | url | limpio | limpio | 0 | Tranco, puesto 245 |
| TR-0246 | url | limpio | limpio | 0 | Tranco, puesto 246 |
| TR-0247 | url | limpio | limpio | 0 | Tranco, puesto 247 |
| TR-0248 | url | limpio | limpio | 0 | Tranco, puesto 248 |
| TR-0249 | url | limpio | limpio | 0 | Tranco, puesto 249 |
| TR-0250 | url | limpio | limpio | 0 | Tranco, puesto 250 |
| TR-0251 | url | limpio | limpio | 0 | Tranco, puesto 251 |
| TR-0252 | url | limpio | limpio | 0 | Tranco, puesto 252 |
| TR-0253 | url | limpio | alerta | 30 | Tranco, puesto 253 |
| TR-0254 | url | limpio | limpio | 0 | Tranco, puesto 254 |
| TR-0255 | url | limpio | limpio | 0 | Tranco, puesto 255 |
| TR-0256 | url | limpio | limpio | 0 | Tranco, puesto 256 |
| TR-0257 | url | limpio | limpio | 0 | Tranco, puesto 257 |
| TR-0258 | url | limpio | limpio | 12 | Tranco, puesto 258 |
| TR-0259 | url | limpio | limpio | 0 | Tranco, puesto 259 |
| TR-0260 | url | limpio | limpio | 0 | Tranco, puesto 260 |
| TR-0261 | url | limpio | limpio | 0 | Tranco, puesto 261 |
| TR-0262 | url | limpio | limpio | 0 | Tranco, puesto 262 |
| TR-0263 | url | limpio | limpio | 0 | Tranco, puesto 263 |
| TR-0264 | url | limpio | limpio | 0 | Tranco, puesto 264 |
| TR-0265 | url | limpio | limpio | 0 | Tranco, puesto 265 |
| TR-0266 | url | limpio | limpio | 0 | Tranco, puesto 266 |
| TR-0267 | url | limpio | limpio | 0 | Tranco, puesto 267 |
| TR-0268 | url | limpio | limpio | 0 | Tranco, puesto 268 |
| TR-0269 | url | limpio | limpio | 0 | Tranco, puesto 269 |
| TR-0270 | url | limpio | limpio | 0 | Tranco, puesto 270 |
| TR-0271 | url | limpio | limpio | 0 | Tranco, puesto 271 |
| TR-0272 | url | limpio | limpio | 0 | Tranco, puesto 272 |
| TR-0273 | url | limpio | limpio | 0 | Tranco, puesto 273 |
| TR-0274 | url | limpio | alerta | 30 | Tranco, puesto 274 |
| TR-0275 | url | limpio | limpio | 0 | Tranco, puesto 275 |
| TR-0276 | url | limpio | limpio | 0 | Tranco, puesto 276 |
| TR-0277 | url | limpio | limpio | 0 | Tranco, puesto 277 |
| TR-0278 | url | limpio | limpio | 0 | Tranco, puesto 278 |
| TR-0279 | url | limpio | limpio | 0 | Tranco, puesto 279 |
| TR-0280 | url | limpio | limpio | 0 | Tranco, puesto 280 |
| TR-0281 | url | limpio | limpio | 0 | Tranco, puesto 281 |
| TR-0282 | url | limpio | limpio | 0 | Tranco, puesto 282 |
| TR-0283 | url | limpio | limpio | 0 | Tranco, puesto 283 |
| TR-0284 | url | limpio | limpio | 0 | Tranco, puesto 284 |
| TR-0285 | url | limpio | limpio | 0 | Tranco, puesto 285 |
| TR-0286 | url | limpio | limpio | 0 | Tranco, puesto 286 |
| TR-0287 | url | limpio | limpio | 0 | Tranco, puesto 287 |
| TR-0288 | url | limpio | limpio | 0 | Tranco, puesto 288 |
| TR-0289 | url | limpio | alerta | 30 | Tranco, puesto 289 |
| TR-0290 | url | limpio | limpio | 0 | Tranco, puesto 290 |
| TR-0291 | url | limpio | limpio | 0 | Tranco, puesto 291 |
| TR-0292 | url | limpio | limpio | 0 | Tranco, puesto 292 |
| TR-0293 | url | limpio | limpio | 0 | Tranco, puesto 293 |
| TR-0294 | url | limpio | limpio | 0 | Tranco, puesto 294 |
| TR-0295 | url | limpio | limpio | 0 | Tranco, puesto 295 |
| TR-0296 | url | limpio | limpio | 0 | Tranco, puesto 296 |
| TR-0297 | url | limpio | limpio | 0 | Tranco, puesto 297 |
| TR-0298 | url | limpio | limpio | 0 | Tranco, puesto 298 |
| TR-0299 | url | limpio | limpio | 0 | Tranco, puesto 299 |
| TR-0300 | url | limpio | limpio | 0 | Tranco, puesto 300 |
| TR-0301 | url | limpio | limpio | 0 | Tranco, puesto 301 |
| TR-0302 | url | limpio | limpio | 0 | Tranco, puesto 302 |
| TR-0303 | url | limpio | limpio | 0 | Tranco, puesto 303 |
| TR-0304 | url | limpio | limpio | 0 | Tranco, puesto 304 |
| TR-0305 | url | limpio | limpio | 0 | Tranco, puesto 305 |
| TR-0306 | url | limpio | limpio | 0 | Tranco, puesto 306 |
| TR-0307 | url | limpio | limpio | 0 | Tranco, puesto 307 |
| TR-0308 | url | limpio | limpio | 0 | Tranco, puesto 308 |
| TR-0309 | url | limpio | alerta | 30 | Tranco, puesto 309 |
| TR-0310 | url | limpio | limpio | 0 | Tranco, puesto 310 |
| TR-0311 | url | limpio | limpio | 0 | Tranco, puesto 311 |
| TR-0312 | url | limpio | limpio | 12 | Tranco, puesto 312 |
| TR-0313 | url | limpio | limpio | 0 | Tranco, puesto 313 |
| TR-0314 | url | limpio | limpio | 0 | Tranco, puesto 314 |
| TR-0315 | url | limpio | limpio | 0 | Tranco, puesto 315 |
| TR-0316 | url | limpio | limpio | 0 | Tranco, puesto 316 |
| TR-0317 | url | limpio | limpio | 0 | Tranco, puesto 317 |
| TR-0318 | url | limpio | limpio | 0 | Tranco, puesto 318 |
| TR-0319 | url | limpio | limpio | 0 | Tranco, puesto 319 |
| TR-0320 | url | limpio | limpio | 0 | Tranco, puesto 320 |
| TR-0321 | url | limpio | limpio | 0 | Tranco, puesto 321 |
| TR-0322 | url | limpio | limpio | 0 | Tranco, puesto 322 |
| TR-0323 | url | limpio | limpio | 0 | Tranco, puesto 323 |
| TR-0324 | url | limpio | limpio | 0 | Tranco, puesto 324 |
| TR-0325 | url | limpio | limpio | 0 | Tranco, puesto 325 |
| TR-0326 | url | limpio | limpio | 0 | Tranco, puesto 326 |
| TR-0327 | url | limpio | limpio | 0 | Tranco, puesto 327 |
| TR-0328 | url | limpio | limpio | 0 | Tranco, puesto 328 |
| TR-0329 | url | limpio | limpio | 0 | Tranco, puesto 329 |
| TR-0330 | url | limpio | limpio | 0 | Tranco, puesto 330 |
| TR-0331 | url | limpio | limpio | 0 | Tranco, puesto 331 |
| TR-0332 | url | limpio | limpio | 0 | Tranco, puesto 332 |
| TR-0333 | url | limpio | limpio | 0 | Tranco, puesto 333 |
| TR-0334 | url | limpio | limpio | 0 | Tranco, puesto 334 |
| TR-0335 | url | limpio | limpio | 0 | Tranco, puesto 335 |
| TR-0336 | url | limpio | limpio | 0 | Tranco, puesto 336 |
| TR-0337 | url | limpio | limpio | 0 | Tranco, puesto 337 |
| TR-0338 | url | limpio | limpio | 0 | Tranco, puesto 338 |
| TR-0339 | url | limpio | limpio | 0 | Tranco, puesto 339 |
| TR-0340 | url | limpio | limpio | 0 | Tranco, puesto 340 |
| TR-0341 | url | limpio | limpio | 0 | Tranco, puesto 341 |
| TR-0342 | url | limpio | limpio | 0 | Tranco, puesto 342 |
| TR-0343 | url | limpio | limpio | 0 | Tranco, puesto 343 |
| TR-0344 | url | limpio | limpio | 0 | Tranco, puesto 344 |
| TR-0345 | url | limpio | limpio | 0 | Tranco, puesto 345 |
| TR-0346 | url | limpio | limpio | 0 | Tranco, puesto 346 |
| TR-0347 | url | limpio | limpio | 0 | Tranco, puesto 347 |
| TR-0348 | url | limpio | limpio | 0 | Tranco, puesto 348 |
| TR-0349 | url | limpio | limpio | 0 | Tranco, puesto 349 |
| TR-0350 | url | limpio | limpio | 0 | Tranco, puesto 350 |
| TR-0351 | url | limpio | limpio | 0 | Tranco, puesto 351 |
| TR-0352 | url | limpio | limpio | 0 | Tranco, puesto 352 |
| TR-0353 | url | limpio | limpio | 0 | Tranco, puesto 353 |
| TR-0354 | url | limpio | limpio | 0 | Tranco, puesto 354 |
| TR-0355 | url | limpio | limpio | 0 | Tranco, puesto 355 |
| TR-0356 | url | limpio | limpio | 0 | Tranco, puesto 356 |
| TR-0357 | url | limpio | limpio | 0 | Tranco, puesto 357 |
| TR-0358 | url | limpio | limpio | 0 | Tranco, puesto 358 |
| TR-0359 | url | limpio | limpio | 0 | Tranco, puesto 359 |
| TR-0360 | url | limpio | limpio | 0 | Tranco, puesto 360 |
| TR-0361 | url | limpio | limpio | 0 | Tranco, puesto 361 |
| TR-0362 | url | limpio | limpio | 0 | Tranco, puesto 362 |
| TR-0363 | url | limpio | limpio | 0 | Tranco, puesto 363 |
| TR-0364 | url | limpio | limpio | 0 | Tranco, puesto 364 |
| TR-0365 | url | limpio | limpio | 0 | Tranco, puesto 365 |
| TR-0366 | url | limpio | limpio | 0 | Tranco, puesto 366 |
| TR-0367 | url | limpio | limpio | 0 | Tranco, puesto 367 |
| TR-0368 | url | limpio | limpio | 0 | Tranco, puesto 368 |
| TR-0369 | url | limpio | limpio | 0 | Tranco, puesto 369 |
| TR-0370 | url | limpio | limpio | 0 | Tranco, puesto 370 |
| TR-0371 | url | limpio | limpio | 0 | Tranco, puesto 371 |
| TR-0372 | url | limpio | limpio | 0 | Tranco, puesto 372 |
| TR-0373 | url | limpio | limpio | 0 | Tranco, puesto 373 |
| TR-0374 | url | limpio | limpio | 0 | Tranco, puesto 374 |
| TR-0375 | url | limpio | limpio | 0 | Tranco, puesto 375 |
| TR-0376 | url | limpio | limpio | 0 | Tranco, puesto 376 |
| TR-0377 | url | limpio | limpio | 0 | Tranco, puesto 377 |
| TR-0378 | url | limpio | limpio | 0 | Tranco, puesto 378 |
| TR-0379 | url | limpio | limpio | 0 | Tranco, puesto 379 |
| TR-0380 | url | limpio | limpio | 0 | Tranco, puesto 380 |
| TR-0381 | url | limpio | limpio | 0 | Tranco, puesto 381 |
| TR-0382 | url | limpio | limpio | 0 | Tranco, puesto 382 |
| TR-0383 | url | limpio | limpio | 0 | Tranco, puesto 383 |
| TR-0384 | url | limpio | alerta | 30 | Tranco, puesto 384 |
| TR-0385 | url | limpio | limpio | 0 | Tranco, puesto 385 |
| TR-0386 | url | limpio | limpio | 0 | Tranco, puesto 386 |
| TR-0387 | url | limpio | limpio | 0 | Tranco, puesto 387 |
| TR-0388 | url | limpio | limpio | 0 | Tranco, puesto 388 |
| TR-0389 | url | limpio | alerta | 30 | Tranco, puesto 389 |
| TR-0390 | url | limpio | limpio | 0 | Tranco, puesto 390 |
| TR-0391 | url | limpio | limpio | 0 | Tranco, puesto 391 |
| TR-0392 | url | limpio | limpio | 0 | Tranco, puesto 392 |
| TR-0393 | url | limpio | limpio | 0 | Tranco, puesto 393 |
| TR-0394 | url | limpio | limpio | 0 | Tranco, puesto 394 |
| TR-0395 | url | limpio | limpio | 0 | Tranco, puesto 395 |
| TR-0396 | url | limpio | limpio | 0 | Tranco, puesto 396 |
| TR-0397 | url | limpio | limpio | 0 | Tranco, puesto 397 |
| TR-0398 | url | limpio | limpio | 0 | Tranco, puesto 398 |
| TR-0399 | url | limpio | limpio | 0 | Tranco, puesto 399 |
| TR-0400 | url | limpio | limpio | 0 | Tranco, puesto 400 |
| TR-0401 | url | limpio | limpio | 0 | Tranco, puesto 401 |
| TR-0402 | url | limpio | limpio | 0 | Tranco, puesto 402 |
| TR-0403 | url | limpio | limpio | 0 | Tranco, puesto 403 |
| TR-0404 | url | limpio | limpio | 0 | Tranco, puesto 404 |
| TR-0405 | url | limpio | limpio | 0 | Tranco, puesto 405 |
| TR-0406 | url | limpio | limpio | 0 | Tranco, puesto 406 |
| TR-0407 | url | limpio | limpio | 0 | Tranco, puesto 407 |
| TR-0408 | url | limpio | limpio | 0 | Tranco, puesto 408 |
| TR-0409 | url | limpio | limpio | 0 | Tranco, puesto 409 |
| TR-0410 | url | limpio | limpio | 0 | Tranco, puesto 410 |
| TR-0411 | url | limpio | limpio | 0 | Tranco, puesto 411 |
| TR-0412 | url | limpio | limpio | 0 | Tranco, puesto 412 |
| TR-0413 | url | limpio | limpio | 0 | Tranco, puesto 413 |
| TR-0414 | url | limpio | limpio | 0 | Tranco, puesto 414 |
| TR-0415 | url | limpio | limpio | 0 | Tranco, puesto 415 |
| TR-0416 | url | limpio | limpio | 0 | Tranco, puesto 416 |
| TR-0417 | url | limpio | limpio | 0 | Tranco, puesto 417 |
| TR-0418 | url | limpio | limpio | 0 | Tranco, puesto 418 |
| TR-0419 | url | limpio | limpio | 0 | Tranco, puesto 419 |
| TR-0420 | url | limpio | limpio | 0 | Tranco, puesto 420 |
| TR-0421 | url | limpio | limpio | 0 | Tranco, puesto 421 |
| TR-0422 | url | limpio | limpio | 0 | Tranco, puesto 422 |
| TR-0423 | url | limpio | limpio | 0 | Tranco, puesto 423 |
| TR-0424 | url | limpio | limpio | 0 | Tranco, puesto 424 |
| TR-0425 | url | limpio | limpio | 0 | Tranco, puesto 425 |
| TR-0426 | url | limpio | limpio | 0 | Tranco, puesto 426 |
| TR-0427 | url | limpio | limpio | 0 | Tranco, puesto 427 |
| TR-0428 | url | limpio | limpio | 0 | Tranco, puesto 428 |
| TR-0429 | url | limpio | limpio | 0 | Tranco, puesto 429 |
| TR-0430 | url | limpio | limpio | 0 | Tranco, puesto 430 |
| TR-0431 | url | limpio | limpio | 0 | Tranco, puesto 431 |
| TR-0432 | url | limpio | limpio | 0 | Tranco, puesto 432 |
| TR-0433 | url | limpio | limpio | 0 | Tranco, puesto 433 |
| TR-0434 | url | limpio | limpio | 0 | Tranco, puesto 434 |
| TR-0435 | url | limpio | limpio | 0 | Tranco, puesto 435 |
| TR-0436 | url | limpio | limpio | 0 | Tranco, puesto 436 |
| TR-0437 | url | limpio | limpio | 0 | Tranco, puesto 437 |
| TR-0438 | url | limpio | limpio | 0 | Tranco, puesto 438 |
| TR-0439 | url | limpio | limpio | 0 | Tranco, puesto 439 |
| TR-0440 | url | limpio | limpio | 0 | Tranco, puesto 440 |
| TR-0441 | url | limpio | limpio | 0 | Tranco, puesto 441 |
| TR-0442 | url | limpio | limpio | 0 | Tranco, puesto 442 |
| TR-0443 | url | limpio | limpio | 0 | Tranco, puesto 443 |
| TR-0444 | url | limpio | limpio | 0 | Tranco, puesto 444 |
| TR-0445 | url | limpio | limpio | 0 | Tranco, puesto 445 |
| TR-0446 | url | limpio | limpio | 0 | Tranco, puesto 446 |
| TR-0447 | url | limpio | limpio | 0 | Tranco, puesto 447 |
| TR-0448 | url | limpio | limpio | 0 | Tranco, puesto 448 |
| TR-0449 | url | limpio | limpio | 0 | Tranco, puesto 449 |
| TR-0450 | url | limpio | limpio | 0 | Tranco, puesto 450 |
| TR-0451 | url | limpio | limpio | 0 | Tranco, puesto 451 |
| TR-0452 | url | limpio | limpio | 0 | Tranco, puesto 452 |
| TR-0453 | url | limpio | limpio | 0 | Tranco, puesto 453 |
| TR-0454 | url | limpio | limpio | 0 | Tranco, puesto 454 |
| TR-0455 | url | limpio | limpio | 0 | Tranco, puesto 455 |
| TR-0456 | url | limpio | limpio | 0 | Tranco, puesto 456 |
| TR-0457 | url | limpio | limpio | 0 | Tranco, puesto 457 |
| TR-0458 | url | limpio | limpio | 0 | Tranco, puesto 458 |
| TR-0459 | url | limpio | limpio | 0 | Tranco, puesto 459 |
| TR-0460 | url | limpio | limpio | 0 | Tranco, puesto 460 |
| TR-0461 | url | limpio | limpio | 0 | Tranco, puesto 461 |
| TR-0462 | url | limpio | limpio | 0 | Tranco, puesto 462 |
| TR-0463 | url | limpio | limpio | 0 | Tranco, puesto 463 |
| TR-0464 | url | limpio | limpio | 0 | Tranco, puesto 464 |
| TR-0465 | url | limpio | limpio | 0 | Tranco, puesto 465 |
| TR-0466 | url | limpio | limpio | 0 | Tranco, puesto 466 |
| TR-0467 | url | limpio | limpio | 0 | Tranco, puesto 467 |
| TR-0468 | url | limpio | limpio | 0 | Tranco, puesto 468 |
| TR-0469 | url | limpio | limpio | 0 | Tranco, puesto 469 |
| TR-0470 | url | limpio | limpio | 0 | Tranco, puesto 470 |
| TR-0471 | url | limpio | limpio | 0 | Tranco, puesto 471 |
| TR-0472 | url | limpio | limpio | 0 | Tranco, puesto 472 |
| TR-0473 | url | limpio | limpio | 0 | Tranco, puesto 473 |
| TR-0474 | url | limpio | limpio | 0 | Tranco, puesto 474 |
| TR-0475 | url | limpio | limpio | 0 | Tranco, puesto 475 |
| TR-0476 | url | limpio | limpio | 0 | Tranco, puesto 476 |
| TR-0477 | url | limpio | limpio | 0 | Tranco, puesto 477 |
| TR-0478 | url | limpio | limpio | 0 | Tranco, puesto 478 |
| TR-0479 | url | limpio | limpio | 0 | Tranco, puesto 479 |
| TR-0480 | url | limpio | limpio | 0 | Tranco, puesto 480 |
| TR-0481 | url | limpio | limpio | 0 | Tranco, puesto 481 |
| TR-0482 | url | limpio | limpio | 0 | Tranco, puesto 482 |
| TR-0483 | url | limpio | limpio | 0 | Tranco, puesto 483 |
| TR-0484 | url | limpio | limpio | 0 | Tranco, puesto 484 |
| TR-0485 | url | limpio | limpio | 0 | Tranco, puesto 485 |
| TR-0486 | url | limpio | limpio | 0 | Tranco, puesto 486 |
| TR-0487 | url | limpio | limpio | 0 | Tranco, puesto 487 |
| TR-0488 | url | limpio | limpio | 0 | Tranco, puesto 488 |
| TR-0489 | url | limpio | limpio | 0 | Tranco, puesto 489 |
| TR-0490 | url | limpio | limpio | 0 | Tranco, puesto 490 |
| TR-0491 | url | limpio | limpio | 0 | Tranco, puesto 491 |
| TR-0492 | url | limpio | alerta | 30 | Tranco, puesto 492 |
| TR-0493 | url | limpio | limpio | 0 | Tranco, puesto 493 |
| TR-0494 | url | limpio | limpio | 0 | Tranco, puesto 494 |
| TR-0495 | url | limpio | limpio | 0 | Tranco, puesto 495 |
| TR-0496 | url | limpio | limpio | 0 | Tranco, puesto 496 |
| TR-0497 | url | limpio | limpio | 0 | Tranco, puesto 497 |
| TR-0498 | url | limpio | limpio | 0 | Tranco, puesto 498 |
| TR-0499 | url | limpio | limpio | 0 | Tranco, puesto 499 |
| TR-0500 | url | limpio | limpio | 0 | Tranco, puesto 500 |
| TR-0501 | url | limpio | limpio | 0 | Tranco, puesto 501 |
| TR-0502 | url | limpio | limpio | 0 | Tranco, puesto 502 |
| TR-0503 | url | limpio | limpio | 0 | Tranco, puesto 503 |
| TR-0504 | url | limpio | limpio | 0 | Tranco, puesto 504 |
| TR-0505 | url | limpio | limpio | 0 | Tranco, puesto 505 |
| TR-0506 | url | limpio | limpio | 0 | Tranco, puesto 506 |
| TR-0507 | url | limpio | limpio | 0 | Tranco, puesto 507 |
| TR-0508 | url | limpio | limpio | 0 | Tranco, puesto 508 |
| TR-0509 | url | limpio | limpio | 0 | Tranco, puesto 509 |
| TR-0510 | url | limpio | limpio | 0 | Tranco, puesto 510 |
| TR-0511 | url | limpio | limpio | 0 | Tranco, puesto 511 |
| TR-0512 | url | limpio | limpio | 0 | Tranco, puesto 512 |
| TR-0513 | url | limpio | limpio | 0 | Tranco, puesto 513 |
| TR-0514 | url | limpio | limpio | 0 | Tranco, puesto 514 |
| TR-0515 | url | limpio | limpio | 0 | Tranco, puesto 515 |
| TR-0516 | url | limpio | limpio | 0 | Tranco, puesto 516 |
| TR-0517 | url | limpio | limpio | 0 | Tranco, puesto 517 |
| TR-0518 | url | limpio | limpio | 0 | Tranco, puesto 518 |
| TR-0519 | url | limpio | limpio | 0 | Tranco, puesto 519 |
| TR-0520 | url | limpio | limpio | 0 | Tranco, puesto 520 |
| TR-0521 | url | limpio | alerta | 30 | Tranco, puesto 521 |
| TR-0522 | url | limpio | limpio | 0 | Tranco, puesto 522 |
| TR-0523 | url | limpio | limpio | 0 | Tranco, puesto 523 |
| TR-0524 | url | limpio | limpio | 0 | Tranco, puesto 524 |
| TR-0525 | url | limpio | limpio | 0 | Tranco, puesto 525 |
| TR-0526 | url | limpio | limpio | 0 | Tranco, puesto 526 |
| TR-0527 | url | limpio | limpio | 0 | Tranco, puesto 527 |
| TR-0528 | url | limpio | limpio | 0 | Tranco, puesto 528 |
| TR-0529 | url | limpio | limpio | 0 | Tranco, puesto 529 |
| TR-0530 | url | limpio | limpio | 0 | Tranco, puesto 530 |
| TR-0531 | url | limpio | limpio | 0 | Tranco, puesto 531 |
| TR-0532 | url | limpio | limpio | 0 | Tranco, puesto 532 |
| TR-0533 | url | limpio | limpio | 0 | Tranco, puesto 533 |
| TR-0534 | url | limpio | limpio | 0 | Tranco, puesto 534 |
| TR-0535 | url | limpio | limpio | 0 | Tranco, puesto 535 |
| TR-0536 | url | limpio | limpio | 0 | Tranco, puesto 536 |
| TR-0537 | url | limpio | limpio | 0 | Tranco, puesto 537 |
| TR-0538 | url | limpio | limpio | 0 | Tranco, puesto 538 |
| TR-0539 | url | limpio | limpio | 0 | Tranco, puesto 539 |
| TR-0540 | url | limpio | limpio | 0 | Tranco, puesto 540 |
| TR-0541 | url | limpio | limpio | 0 | Tranco, puesto 541 |
| TR-0542 | url | limpio | limpio | 0 | Tranco, puesto 542 |
| TR-0543 | url | limpio | limpio | 0 | Tranco, puesto 543 |
| TR-0544 | url | limpio | limpio | 0 | Tranco, puesto 544 |
| TR-0545 | url | limpio | limpio | 0 | Tranco, puesto 545 |
| TR-0546 | url | limpio | limpio | 0 | Tranco, puesto 546 |
| TR-0547 | url | limpio | limpio | 0 | Tranco, puesto 547 |
| TR-0548 | url | limpio | limpio | 0 | Tranco, puesto 548 |
| TR-0549 | url | limpio | limpio | 0 | Tranco, puesto 549 |
| TR-0550 | url | limpio | limpio | 0 | Tranco, puesto 550 |
| TR-0551 | url | limpio | limpio | 0 | Tranco, puesto 551 |
| TR-0552 | url | limpio | limpio | 0 | Tranco, puesto 552 |
| TR-0553 | url | limpio | limpio | 0 | Tranco, puesto 553 |
| TR-0554 | url | limpio | limpio | 0 | Tranco, puesto 554 |
| TR-0555 | url | limpio | limpio | 0 | Tranco, puesto 555 |
| TR-0556 | url | limpio | limpio | 0 | Tranco, puesto 556 |
| TR-0557 | url | limpio | limpio | 0 | Tranco, puesto 557 |
| TR-0558 | url | limpio | limpio | 0 | Tranco, puesto 558 |
| TR-0559 | url | limpio | limpio | 0 | Tranco, puesto 559 |
| TR-0560 | url | limpio | limpio | 0 | Tranco, puesto 560 |
| TR-0561 | url | limpio | limpio | 0 | Tranco, puesto 561 |
| TR-0562 | url | limpio | limpio | 0 | Tranco, puesto 562 |
| TR-0563 | url | limpio | limpio | 0 | Tranco, puesto 563 |
| TR-0564 | url | limpio | limpio | 0 | Tranco, puesto 564 |
| TR-0565 | url | limpio | limpio | 0 | Tranco, puesto 565 |
| TR-0566 | url | limpio | limpio | 0 | Tranco, puesto 566 |
| TR-0567 | url | limpio | limpio | 0 | Tranco, puesto 567 |
| TR-0568 | url | limpio | limpio | 0 | Tranco, puesto 568 |
| TR-0569 | url | limpio | limpio | 0 | Tranco, puesto 569 |
| TR-0570 | url | limpio | limpio | 0 | Tranco, puesto 570 |
| TR-0571 | url | limpio | limpio | 0 | Tranco, puesto 571 |
| TR-0572 | url | limpio | limpio | 0 | Tranco, puesto 572 |
| TR-0573 | url | limpio | limpio | 0 | Tranco, puesto 573 |
| TR-0574 | url | limpio | limpio | 0 | Tranco, puesto 574 |
| TR-0575 | url | limpio | limpio | 0 | Tranco, puesto 575 |
| TR-0576 | url | limpio | limpio | 0 | Tranco, puesto 576 |
| TR-0577 | url | limpio | limpio | 0 | Tranco, puesto 577 |
| TR-0578 | url | limpio | limpio | 0 | Tranco, puesto 578 |
| TR-0579 | url | limpio | limpio | 0 | Tranco, puesto 579 |
| TR-0580 | url | limpio | limpio | 0 | Tranco, puesto 580 |
| TR-0581 | url | limpio | limpio | 0 | Tranco, puesto 581 |
| TR-0582 | url | limpio | limpio | 0 | Tranco, puesto 582 |
| TR-0583 | url | limpio | limpio | 0 | Tranco, puesto 583 |
| TR-0584 | url | limpio | limpio | 0 | Tranco, puesto 584 |
| TR-0585 | url | limpio | limpio | 0 | Tranco, puesto 585 |
| TR-0586 | url | limpio | limpio | 0 | Tranco, puesto 586 |
| TR-0587 | url | limpio | limpio | 0 | Tranco, puesto 587 |
| TR-0588 | url | limpio | limpio | 0 | Tranco, puesto 588 |
| TR-0589 | url | limpio | limpio | 0 | Tranco, puesto 589 |
| TR-0590 | url | limpio | limpio | 0 | Tranco, puesto 590 |
| TR-0591 | url | limpio | limpio | 0 | Tranco, puesto 591 |
| TR-0592 | url | limpio | limpio | 0 | Tranco, puesto 592 |
| TR-0593 | url | limpio | limpio | 0 | Tranco, puesto 593 |
| TR-0594 | url | limpio | limpio | 0 | Tranco, puesto 594 |
| TR-0595 | url | limpio | limpio | 0 | Tranco, puesto 595 |
| TR-0596 | url | limpio | limpio | 0 | Tranco, puesto 596 |
| TR-0597 | url | limpio | limpio | 0 | Tranco, puesto 597 |
| TR-0598 | url | limpio | limpio | 0 | Tranco, puesto 598 |
| TR-0599 | url | limpio | limpio | 0 | Tranco, puesto 599 |
| TR-0600 | url | limpio | limpio | 0 | Tranco, puesto 600 |
| TR-0601 | url | limpio | limpio | 0 | Tranco, puesto 601 |
| TR-0602 | url | limpio | limpio | 0 | Tranco, puesto 602 |
| TR-0603 | url | limpio | limpio | 0 | Tranco, puesto 603 |
| TR-0604 | url | limpio | limpio | 0 | Tranco, puesto 604 |
| TR-0605 | url | limpio | limpio | 0 | Tranco, puesto 605 |
| TR-0606 | url | limpio | limpio | 0 | Tranco, puesto 606 |
| TR-0607 | url | limpio | limpio | 0 | Tranco, puesto 607 |
| TR-0608 | url | limpio | limpio | 0 | Tranco, puesto 608 |
| TR-0609 | url | limpio | limpio | 0 | Tranco, puesto 609 |
| TR-0610 | url | limpio | limpio | 0 | Tranco, puesto 610 |
| TR-0611 | url | limpio | limpio | 0 | Tranco, puesto 611 |
| TR-0612 | url | limpio | limpio | 0 | Tranco, puesto 612 |
| TR-0613 | url | limpio | limpio | 0 | Tranco, puesto 613 |
| TR-0614 | url | limpio | limpio | 0 | Tranco, puesto 614 |
| TR-0615 | url | limpio | limpio | 0 | Tranco, puesto 615 |
| TR-0616 | url | limpio | limpio | 0 | Tranco, puesto 616 |
| TR-0617 | url | limpio | limpio | 0 | Tranco, puesto 617 |
| TR-0618 | url | limpio | limpio | 0 | Tranco, puesto 618 |
| TR-0619 | url | limpio | limpio | 0 | Tranco, puesto 619 |
| TR-0620 | url | limpio | limpio | 0 | Tranco, puesto 620 |
| TR-0621 | url | limpio | limpio | 0 | Tranco, puesto 621 |
| TR-0622 | url | limpio | limpio | 0 | Tranco, puesto 622 |
| TR-0623 | url | limpio | limpio | 0 | Tranco, puesto 623 |
| TR-0624 | url | limpio | limpio | 0 | Tranco, puesto 624 |
| TR-0625 | url | limpio | limpio | 0 | Tranco, puesto 625 |
| TR-0626 | url | limpio | limpio | 0 | Tranco, puesto 626 |
| TR-0627 | url | limpio | limpio | 0 | Tranco, puesto 627 |
| TR-0628 | url | limpio | limpio | 0 | Tranco, puesto 628 |
| TR-0629 | url | limpio | limpio | 0 | Tranco, puesto 629 |
| TR-0630 | url | limpio | limpio | 0 | Tranco, puesto 630 |
| TR-0631 | url | limpio | limpio | 0 | Tranco, puesto 631 |
| TR-0632 | url | limpio | limpio | 0 | Tranco, puesto 632 |
| TR-0633 | url | limpio | limpio | 0 | Tranco, puesto 633 |
| TR-0634 | url | limpio | limpio | 0 | Tranco, puesto 634 |
| TR-0635 | url | limpio | limpio | 0 | Tranco, puesto 635 |
| TR-0636 | url | limpio | limpio | 0 | Tranco, puesto 636 |
| TR-0637 | url | limpio | limpio | 0 | Tranco, puesto 637 |
| TR-0638 | url | limpio | limpio | 0 | Tranco, puesto 638 |
| TR-0639 | url | limpio | limpio | 0 | Tranco, puesto 639 |
| TR-0640 | url | limpio | limpio | 0 | Tranco, puesto 640 |
| TR-0641 | url | limpio | limpio | 0 | Tranco, puesto 641 |
| TR-0642 | url | limpio | limpio | 0 | Tranco, puesto 642 |
| TR-0643 | url | limpio | limpio | 0 | Tranco, puesto 643 |
| TR-0644 | url | limpio | limpio | 0 | Tranco, puesto 644 |
| TR-0645 | url | limpio | limpio | 0 | Tranco, puesto 645 |
| TR-0646 | url | limpio | limpio | 0 | Tranco, puesto 646 |
| TR-0647 | url | limpio | limpio | 0 | Tranco, puesto 647 |
| TR-0648 | url | limpio | limpio | 0 | Tranco, puesto 648 |
| TR-0649 | url | limpio | limpio | 0 | Tranco, puesto 649 |
| TR-0650 | url | limpio | limpio | 0 | Tranco, puesto 650 |
| TR-0651 | url | limpio | limpio | 0 | Tranco, puesto 651 |
| TR-0652 | url | limpio | limpio | 0 | Tranco, puesto 652 |
| TR-0653 | url | limpio | limpio | 0 | Tranco, puesto 653 |
| TR-0654 | url | limpio | limpio | 0 | Tranco, puesto 654 |
| TR-0655 | url | limpio | limpio | 0 | Tranco, puesto 655 |
| TR-0656 | url | limpio | limpio | 0 | Tranco, puesto 656 |
| TR-0657 | url | limpio | limpio | 0 | Tranco, puesto 657 |
| TR-0658 | url | limpio | limpio | 0 | Tranco, puesto 658 |
| TR-0659 | url | limpio | limpio | 0 | Tranco, puesto 659 |
| TR-0660 | url | limpio | limpio | 0 | Tranco, puesto 660 |
| TR-0661 | url | limpio | limpio | 0 | Tranco, puesto 661 |
| TR-0662 | url | limpio | limpio | 0 | Tranco, puesto 662 |
| TR-0663 | url | limpio | limpio | 0 | Tranco, puesto 663 |
| TR-0664 | url | limpio | limpio | 0 | Tranco, puesto 664 |
| TR-0665 | url | limpio | limpio | 0 | Tranco, puesto 665 |
| TR-0666 | url | limpio | limpio | 0 | Tranco, puesto 666 |
| TR-0667 | url | limpio | limpio | 0 | Tranco, puesto 667 |
| TR-0668 | url | limpio | limpio | 0 | Tranco, puesto 668 |
| TR-0669 | url | limpio | limpio | 0 | Tranco, puesto 669 |
| TR-0670 | url | limpio | limpio | 0 | Tranco, puesto 670 |
| TR-0671 | url | limpio | limpio | 0 | Tranco, puesto 671 |
| TR-0672 | url | limpio | limpio | 0 | Tranco, puesto 672 |
| TR-0673 | url | limpio | limpio | 0 | Tranco, puesto 673 |
| TR-0674 | url | limpio | limpio | 0 | Tranco, puesto 674 |
| TR-0675 | url | limpio | limpio | 0 | Tranco, puesto 675 |
| TR-0676 | url | limpio | limpio | 0 | Tranco, puesto 676 |
| TR-0677 | url | limpio | limpio | 0 | Tranco, puesto 677 |
| TR-0678 | url | limpio | limpio | 0 | Tranco, puesto 678 |
| TR-0679 | url | limpio | limpio | 0 | Tranco, puesto 679 |
| TR-0680 | url | limpio | limpio | 0 | Tranco, puesto 680 |
| TR-0681 | url | limpio | limpio | 0 | Tranco, puesto 681 |
| TR-0682 | url | limpio | limpio | 0 | Tranco, puesto 682 |
| TR-0683 | url | limpio | limpio | 0 | Tranco, puesto 683 |
| TR-0684 | url | limpio | limpio | 0 | Tranco, puesto 684 |
| TR-0685 | url | limpio | limpio | 0 | Tranco, puesto 685 |
| TR-0686 | url | limpio | limpio | 0 | Tranco, puesto 686 |
| TR-0687 | url | limpio | limpio | 0 | Tranco, puesto 687 |
| TR-0688 | url | limpio | limpio | 0 | Tranco, puesto 688 |
| TR-0689 | url | limpio | limpio | 0 | Tranco, puesto 689 |
| TR-0690 | url | limpio | limpio | 0 | Tranco, puesto 690 |
| TR-0691 | url | limpio | limpio | 0 | Tranco, puesto 691 |
| TR-0692 | url | limpio | limpio | 0 | Tranco, puesto 692 |
| TR-0693 | url | limpio | limpio | 0 | Tranco, puesto 693 |
| TR-0694 | url | limpio | limpio | 0 | Tranco, puesto 694 |
| TR-0695 | url | limpio | limpio | 0 | Tranco, puesto 695 |
| TR-0696 | url | limpio | limpio | 0 | Tranco, puesto 696 |
| TR-0697 | url | limpio | limpio | 0 | Tranco, puesto 697 |
| TR-0698 | url | limpio | limpio | 0 | Tranco, puesto 698 |
| TR-0699 | url | limpio | limpio | 0 | Tranco, puesto 699 |
| TR-0700 | url | limpio | limpio | 0 | Tranco, puesto 700 |
| TR-0701 | url | limpio | limpio | 0 | Tranco, puesto 701 |
| TR-0702 | url | limpio | limpio | 0 | Tranco, puesto 702 |
| TR-0703 | url | limpio | limpio | 0 | Tranco, puesto 703 |
| TR-0704 | url | limpio | limpio | 0 | Tranco, puesto 704 |
| TR-0705 | url | limpio | limpio | 0 | Tranco, puesto 705 |
| TR-0706 | url | limpio | limpio | 0 | Tranco, puesto 706 |
| TR-0707 | url | limpio | limpio | 0 | Tranco, puesto 707 |
| TR-0708 | url | limpio | limpio | 0 | Tranco, puesto 708 |
| TR-0709 | url | limpio | limpio | 0 | Tranco, puesto 709 |
| TR-0710 | url | limpio | limpio | 0 | Tranco, puesto 710 |
| TR-0711 | url | limpio | limpio | 0 | Tranco, puesto 711 |
| TR-0712 | url | limpio | limpio | 0 | Tranco, puesto 712 |
| TR-0713 | url | limpio | limpio | 0 | Tranco, puesto 713 |
| TR-0714 | url | limpio | limpio | 0 | Tranco, puesto 714 |
| TR-0715 | url | limpio | limpio | 0 | Tranco, puesto 715 |
| TR-0716 | url | limpio | limpio | 0 | Tranco, puesto 716 |
| TR-0717 | url | limpio | limpio | 0 | Tranco, puesto 717 |
| TR-0718 | url | limpio | limpio | 0 | Tranco, puesto 718 |
| TR-0719 | url | limpio | limpio | 0 | Tranco, puesto 719 |
| TR-0720 | url | limpio | limpio | 0 | Tranco, puesto 720 |
| TR-0721 | url | limpio | limpio | 0 | Tranco, puesto 721 |
| TR-0722 | url | limpio | limpio | 0 | Tranco, puesto 722 |
| TR-0723 | url | limpio | limpio | 0 | Tranco, puesto 723 |
| TR-0724 | url | limpio | limpio | 0 | Tranco, puesto 724 |
| TR-0725 | url | limpio | limpio | 0 | Tranco, puesto 725 |
| TR-0726 | url | limpio | limpio | 0 | Tranco, puesto 726 |
| TR-0727 | url | limpio | limpio | 0 | Tranco, puesto 727 |
| TR-0728 | url | limpio | limpio | 0 | Tranco, puesto 728 |
| TR-0729 | url | limpio | limpio | 0 | Tranco, puesto 729 |
| TR-0730 | url | limpio | limpio | 0 | Tranco, puesto 730 |
| TR-0731 | url | limpio | limpio | 0 | Tranco, puesto 731 |
| TR-0732 | url | limpio | limpio | 0 | Tranco, puesto 732 |
| TR-0733 | url | limpio | limpio | 0 | Tranco, puesto 733 |
| TR-0734 | url | limpio | limpio | 0 | Tranco, puesto 734 |
| TR-0735 | url | limpio | limpio | 0 | Tranco, puesto 735 |
| TR-0736 | url | limpio | limpio | 0 | Tranco, puesto 736 |
| TR-0737 | url | limpio | limpio | 0 | Tranco, puesto 737 |
| TR-0738 | url | limpio | limpio | 0 | Tranco, puesto 738 |
| TR-0739 | url | limpio | limpio | 0 | Tranco, puesto 739 |
| TR-0740 | url | limpio | limpio | 0 | Tranco, puesto 740 |
| TR-0741 | url | limpio | limpio | 0 | Tranco, puesto 741 |
| TR-0742 | url | limpio | limpio | 0 | Tranco, puesto 742 |
| TR-0743 | url | limpio | limpio | 0 | Tranco, puesto 743 |
| TR-0744 | url | limpio | limpio | 0 | Tranco, puesto 744 |
| TR-0745 | url | limpio | limpio | 0 | Tranco, puesto 745 |
| TR-0746 | url | limpio | limpio | 0 | Tranco, puesto 746 |
| TR-0747 | url | limpio | limpio | 0 | Tranco, puesto 747 |
| TR-0748 | url | limpio | limpio | 0 | Tranco, puesto 748 |
| TR-0749 | url | limpio | limpio | 0 | Tranco, puesto 749 |
| TR-0750 | url | limpio | limpio | 0 | Tranco, puesto 750 |
| TR-0751 | url | limpio | limpio | 0 | Tranco, puesto 751 |
| TR-0752 | url | limpio | limpio | 0 | Tranco, puesto 752 |
| TR-0753 | url | limpio | limpio | 0 | Tranco, puesto 753 |
| TR-0754 | url | limpio | limpio | 0 | Tranco, puesto 754 |
| TR-0755 | url | limpio | limpio | 0 | Tranco, puesto 755 |
| TR-0756 | url | limpio | limpio | 0 | Tranco, puesto 756 |
| TR-0757 | url | limpio | limpio | 0 | Tranco, puesto 757 |
| TR-0758 | url | limpio | limpio | 0 | Tranco, puesto 758 |
| TR-0759 | url | limpio | limpio | 0 | Tranco, puesto 759 |
| TR-0760 | url | limpio | limpio | 0 | Tranco, puesto 760 |
| TR-0761 | url | limpio | limpio | 0 | Tranco, puesto 761 |
| TR-0762 | url | limpio | limpio | 0 | Tranco, puesto 762 |
| TR-0763 | url | limpio | limpio | 0 | Tranco, puesto 763 |
| TR-0764 | url | limpio | limpio | 0 | Tranco, puesto 764 |
| TR-0765 | url | limpio | limpio | 0 | Tranco, puesto 765 |
| TR-0766 | url | limpio | limpio | 0 | Tranco, puesto 766 |
| TR-0767 | url | limpio | alerta | 30 | Tranco, puesto 767 |
| TR-0768 | url | limpio | limpio | 0 | Tranco, puesto 768 |
| TR-0769 | url | limpio | limpio | 0 | Tranco, puesto 769 |
| TR-0770 | url | limpio | limpio | 0 | Tranco, puesto 770 |
| TR-0771 | url | limpio | limpio | 0 | Tranco, puesto 771 |
| TR-0772 | url | limpio | limpio | 0 | Tranco, puesto 772 |
| TR-0773 | url | limpio | alerta | 30 | Tranco, puesto 773 |
| TR-0774 | url | limpio | limpio | 0 | Tranco, puesto 774 |
| TR-0775 | url | limpio | limpio | 0 | Tranco, puesto 775 |
| TR-0776 | url | limpio | limpio | 0 | Tranco, puesto 776 |
| TR-0777 | url | limpio | limpio | 0 | Tranco, puesto 777 |
| TR-0778 | url | limpio | limpio | 0 | Tranco, puesto 778 |
| TR-0779 | url | limpio | limpio | 0 | Tranco, puesto 779 |
| TR-0780 | url | limpio | limpio | 0 | Tranco, puesto 780 |
| TR-0781 | url | limpio | limpio | 0 | Tranco, puesto 781 |
| TR-0782 | url | limpio | limpio | 0 | Tranco, puesto 782 |
| TR-0783 | url | limpio | limpio | 0 | Tranco, puesto 783 |
| TR-0784 | url | limpio | limpio | 0 | Tranco, puesto 784 |
| TR-0785 | url | limpio | limpio | 0 | Tranco, puesto 785 |
| TR-0786 | url | limpio | limpio | 0 | Tranco, puesto 786 |
| TR-0787 | url | limpio | limpio | 0 | Tranco, puesto 787 |
| TR-0788 | url | limpio | limpio | 0 | Tranco, puesto 788 |
| TR-0789 | url | limpio | limpio | 0 | Tranco, puesto 789 |
| TR-0790 | url | limpio | limpio | 0 | Tranco, puesto 790 |
| TR-0791 | url | limpio | limpio | 0 | Tranco, puesto 791 |
| TR-0792 | url | limpio | limpio | 0 | Tranco, puesto 792 |
| TR-0793 | url | limpio | limpio | 0 | Tranco, puesto 793 |
| TR-0794 | url | limpio | limpio | 0 | Tranco, puesto 794 |
| TR-0795 | url | limpio | limpio | 0 | Tranco, puesto 795 |
| TR-0796 | url | limpio | limpio | 0 | Tranco, puesto 796 |
| TR-0797 | url | limpio | limpio | 0 | Tranco, puesto 797 |
| TR-0798 | url | limpio | limpio | 0 | Tranco, puesto 798 |
| TR-0799 | url | limpio | limpio | 0 | Tranco, puesto 799 |
| TR-0800 | url | limpio | limpio | 0 | Tranco, puesto 800 |
| TR-0801 | url | limpio | limpio | 0 | Tranco, puesto 801 |
| TR-0802 | url | limpio | limpio | 0 | Tranco, puesto 802 |
| TR-0803 | url | limpio | limpio | 0 | Tranco, puesto 803 |
| TR-0804 | url | limpio | limpio | 0 | Tranco, puesto 804 |
| TR-0805 | url | limpio | limpio | 0 | Tranco, puesto 805 |
| TR-0806 | url | limpio | limpio | 0 | Tranco, puesto 806 |
| TR-0807 | url | limpio | limpio | 0 | Tranco, puesto 807 |
| TR-0808 | url | limpio | limpio | 0 | Tranco, puesto 808 |
| TR-0809 | url | limpio | limpio | 0 | Tranco, puesto 809 |
| TR-0810 | url | limpio | limpio | 0 | Tranco, puesto 810 |
| TR-0811 | url | limpio | limpio | 0 | Tranco, puesto 811 |
| TR-0812 | url | limpio | limpio | 0 | Tranco, puesto 812 |
| TR-0813 | url | limpio | limpio | 0 | Tranco, puesto 813 |
| TR-0814 | url | limpio | limpio | 0 | Tranco, puesto 814 |
| TR-0815 | url | limpio | limpio | 0 | Tranco, puesto 815 |
| TR-0816 | url | limpio | limpio | 0 | Tranco, puesto 816 |
| TR-0817 | url | limpio | limpio | 0 | Tranco, puesto 817 |
| TR-0818 | url | limpio | limpio | 0 | Tranco, puesto 818 |
| TR-0819 | url | limpio | limpio | 0 | Tranco, puesto 819 |
| TR-0820 | url | limpio | limpio | 0 | Tranco, puesto 820 |
| TR-0821 | url | limpio | limpio | 0 | Tranco, puesto 821 |
| TR-0822 | url | limpio | limpio | 0 | Tranco, puesto 822 |
| TR-0823 | url | limpio | limpio | 0 | Tranco, puesto 823 |
| TR-0824 | url | limpio | limpio | 0 | Tranco, puesto 824 |
| TR-0825 | url | limpio | limpio | 0 | Tranco, puesto 825 |
| TR-0826 | url | limpio | limpio | 0 | Tranco, puesto 826 |
| TR-0827 | url | limpio | limpio | 0 | Tranco, puesto 827 |
| TR-0828 | url | limpio | limpio | 0 | Tranco, puesto 828 |
| TR-0829 | url | limpio | limpio | 0 | Tranco, puesto 829 |
| TR-0830 | url | limpio | limpio | 0 | Tranco, puesto 830 |
| TR-0831 | url | limpio | limpio | 0 | Tranco, puesto 831 |
| TR-0832 | url | limpio | limpio | 0 | Tranco, puesto 832 |
| TR-0833 | url | limpio | limpio | 0 | Tranco, puesto 833 |
| TR-0834 | url | limpio | limpio | 0 | Tranco, puesto 834 |
| TR-0835 | url | limpio | limpio | 0 | Tranco, puesto 835 |
| TR-0836 | url | limpio | limpio | 0 | Tranco, puesto 836 |
| TR-0837 | url | limpio | limpio | 0 | Tranco, puesto 837 |
| TR-0838 | url | limpio | limpio | 0 | Tranco, puesto 838 |
| TR-0839 | url | limpio | limpio | 0 | Tranco, puesto 839 |
| TR-0840 | url | limpio | limpio | 0 | Tranco, puesto 840 |
| TR-0841 | url | limpio | limpio | 0 | Tranco, puesto 841 |
| TR-0842 | url | limpio | limpio | 0 | Tranco, puesto 842 |
| TR-0843 | url | limpio | limpio | 0 | Tranco, puesto 843 |
| TR-0844 | url | limpio | limpio | 0 | Tranco, puesto 844 |
| TR-0845 | url | limpio | limpio | 0 | Tranco, puesto 845 |
| TR-0846 | url | limpio | limpio | 0 | Tranco, puesto 846 |
| TR-0847 | url | limpio | limpio | 0 | Tranco, puesto 847 |
| TR-0848 | url | limpio | limpio | 0 | Tranco, puesto 848 |
| TR-0849 | url | limpio | limpio | 0 | Tranco, puesto 849 |
| TR-0850 | url | limpio | limpio | 0 | Tranco, puesto 850 |
| TR-0851 | url | limpio | limpio | 0 | Tranco, puesto 851 |
| TR-0852 | url | limpio | limpio | 0 | Tranco, puesto 852 |
| TR-0853 | url | limpio | limpio | 0 | Tranco, puesto 853 |
| TR-0854 | url | limpio | limpio | 0 | Tranco, puesto 854 |
| TR-0855 | url | limpio | limpio | 0 | Tranco, puesto 855 |
| TR-0856 | url | limpio | limpio | 0 | Tranco, puesto 856 |
| TR-0857 | url | limpio | limpio | 0 | Tranco, puesto 857 |
| TR-0858 | url | limpio | limpio | 0 | Tranco, puesto 858 |
| TR-0859 | url | limpio | limpio | 0 | Tranco, puesto 859 |
| TR-0860 | url | limpio | limpio | 0 | Tranco, puesto 860 |
| TR-0861 | url | limpio | alerta | 30 | Tranco, puesto 861 |
| TR-0862 | url | limpio | limpio | 0 | Tranco, puesto 862 |
| TR-0863 | url | limpio | limpio | 0 | Tranco, puesto 863 |
| TR-0864 | url | limpio | limpio | 0 | Tranco, puesto 864 |
| TR-0865 | url | limpio | limpio | 0 | Tranco, puesto 865 |
| TR-0866 | url | limpio | limpio | 0 | Tranco, puesto 866 |
| TR-0867 | url | limpio | limpio | 0 | Tranco, puesto 867 |
| TR-0868 | url | limpio | limpio | 0 | Tranco, puesto 868 |
| TR-0869 | url | limpio | limpio | 0 | Tranco, puesto 869 |
| TR-0870 | url | limpio | limpio | 0 | Tranco, puesto 870 |
| TR-0871 | url | limpio | limpio | 0 | Tranco, puesto 871 |
| TR-0872 | url | limpio | limpio | 0 | Tranco, puesto 872 |
| TR-0873 | url | limpio | limpio | 0 | Tranco, puesto 873 |
| TR-0874 | url | limpio | limpio | 0 | Tranco, puesto 874 |
| TR-0875 | url | limpio | limpio | 0 | Tranco, puesto 875 |
| TR-0876 | url | limpio | limpio | 0 | Tranco, puesto 876 |
| TR-0877 | url | limpio | limpio | 0 | Tranco, puesto 877 |
| TR-0878 | url | limpio | limpio | 0 | Tranco, puesto 878 |
| TR-0879 | url | limpio | limpio | 0 | Tranco, puesto 879 |
| TR-0880 | url | limpio | limpio | 0 | Tranco, puesto 880 |
| TR-0881 | url | limpio | limpio | 0 | Tranco, puesto 881 |
| TR-0882 | url | limpio | limpio | 0 | Tranco, puesto 882 |
| TR-0883 | url | limpio | limpio | 0 | Tranco, puesto 883 |
| TR-0884 | url | limpio | limpio | 0 | Tranco, puesto 884 |
| TR-0885 | url | limpio | limpio | 0 | Tranco, puesto 885 |
| TR-0886 | url | limpio | limpio | 0 | Tranco, puesto 886 |
| TR-0887 | url | limpio | limpio | 0 | Tranco, puesto 887 |
| TR-0888 | url | limpio | limpio | 0 | Tranco, puesto 888 |
| TR-0889 | url | limpio | alerta | 30 | Tranco, puesto 889 |
| TR-0890 | url | limpio | limpio | 0 | Tranco, puesto 890 |
| TR-0891 | url | limpio | limpio | 0 | Tranco, puesto 891 |
| TR-0892 | url | limpio | limpio | 0 | Tranco, puesto 892 |
| TR-0893 | url | limpio | limpio | 0 | Tranco, puesto 893 |
| TR-0894 | url | limpio | limpio | 0 | Tranco, puesto 894 |
| TR-0895 | url | limpio | limpio | 0 | Tranco, puesto 895 |
| TR-0896 | url | limpio | limpio | 0 | Tranco, puesto 896 |
| TR-0897 | url | limpio | limpio | 0 | Tranco, puesto 897 |
| TR-0898 | url | limpio | limpio | 0 | Tranco, puesto 898 |
| TR-0899 | url | limpio | limpio | 0 | Tranco, puesto 899 |
| TR-0900 | url | limpio | limpio | 0 | Tranco, puesto 900 |
| TR-0901 | url | limpio | limpio | 0 | Tranco, puesto 901 |
| TR-0902 | url | limpio | limpio | 0 | Tranco, puesto 902 |
| TR-0903 | url | limpio | limpio | 0 | Tranco, puesto 903 |
| TR-0904 | url | limpio | limpio | 0 | Tranco, puesto 904 |
| TR-0905 | url | limpio | limpio | 0 | Tranco, puesto 905 |
| TR-0906 | url | limpio | limpio | 0 | Tranco, puesto 906 |
| TR-0907 | url | limpio | limpio | 0 | Tranco, puesto 907 |
| TR-0908 | url | limpio | limpio | 0 | Tranco, puesto 908 |
| TR-0909 | url | limpio | limpio | 0 | Tranco, puesto 909 |
| TR-0910 | url | limpio | limpio | 0 | Tranco, puesto 910 |
| TR-0911 | url | limpio | limpio | 0 | Tranco, puesto 911 |
| TR-0912 | url | limpio | limpio | 0 | Tranco, puesto 912 |
| TR-0913 | url | limpio | limpio | 0 | Tranco, puesto 913 |
| TR-0914 | url | limpio | limpio | 0 | Tranco, puesto 914 |
| TR-0915 | url | limpio | limpio | 0 | Tranco, puesto 915 |
| TR-0916 | url | limpio | limpio | 0 | Tranco, puesto 916 |
| TR-0917 | url | limpio | limpio | 0 | Tranco, puesto 917 |
| TR-0918 | url | limpio | limpio | 0 | Tranco, puesto 918 |
| TR-0919 | url | limpio | limpio | 0 | Tranco, puesto 919 |
| TR-0920 | url | limpio | limpio | 0 | Tranco, puesto 920 |
| TR-0921 | url | limpio | limpio | 0 | Tranco, puesto 921 |
| TR-0922 | url | limpio | limpio | 0 | Tranco, puesto 922 |
| TR-0923 | url | limpio | limpio | 0 | Tranco, puesto 923 |
| TR-0924 | url | limpio | limpio | 0 | Tranco, puesto 924 |
| TR-0925 | url | limpio | limpio | 0 | Tranco, puesto 925 |
| TR-0926 | url | limpio | limpio | 0 | Tranco, puesto 926 |
| TR-0927 | url | limpio | limpio | 0 | Tranco, puesto 927 |
| TR-0928 | url | limpio | limpio | 0 | Tranco, puesto 928 |
| TR-0929 | url | limpio | limpio | 0 | Tranco, puesto 929 |
| TR-0930 | url | limpio | limpio | 0 | Tranco, puesto 930 |
| TR-0931 | url | limpio | limpio | 0 | Tranco, puesto 931 |
| TR-0932 | url | limpio | limpio | 0 | Tranco, puesto 932 |
| TR-0933 | url | limpio | limpio | 0 | Tranco, puesto 933 |
| TR-0934 | url | limpio | limpio | 0 | Tranco, puesto 934 |
| TR-0935 | url | limpio | limpio | 0 | Tranco, puesto 935 |
| TR-0936 | url | limpio | limpio | 0 | Tranco, puesto 936 |
| TR-0937 | url | limpio | limpio | 0 | Tranco, puesto 937 |
| TR-0938 | url | limpio | limpio | 0 | Tranco, puesto 938 |
| TR-0939 | url | limpio | limpio | 0 | Tranco, puesto 939 |
| TR-0940 | url | limpio | limpio | 0 | Tranco, puesto 940 |
| TR-0941 | url | limpio | limpio | 0 | Tranco, puesto 941 |
| TR-0942 | url | limpio | limpio | 0 | Tranco, puesto 942 |
| TR-0943 | url | limpio | limpio | 0 | Tranco, puesto 943 |
| TR-0944 | url | limpio | limpio | 0 | Tranco, puesto 944 |
| TR-0945 | url | limpio | limpio | 0 | Tranco, puesto 945 |
| TR-0946 | url | limpio | limpio | 0 | Tranco, puesto 946 |
| TR-0947 | url | limpio | limpio | 0 | Tranco, puesto 947 |
| TR-0948 | url | limpio | limpio | 0 | Tranco, puesto 948 |
| TR-0949 | url | limpio | limpio | 0 | Tranco, puesto 949 |
| TR-0950 | url | limpio | limpio | 0 | Tranco, puesto 950 |
| TR-0951 | url | limpio | limpio | 0 | Tranco, puesto 951 |
| TR-0952 | url | limpio | limpio | 0 | Tranco, puesto 952 |
| TR-0953 | url | limpio | limpio | 0 | Tranco, puesto 953 |
| TR-0954 | url | limpio | limpio | 0 | Tranco, puesto 954 |
| TR-0955 | url | limpio | limpio | 0 | Tranco, puesto 955 |
| TR-0956 | url | limpio | limpio | 0 | Tranco, puesto 956 |
| TR-0957 | url | limpio | limpio | 0 | Tranco, puesto 957 |
| TR-0958 | url | limpio | limpio | 0 | Tranco, puesto 958 |
| TR-0959 | url | limpio | limpio | 0 | Tranco, puesto 959 |
| TR-0960 | url | limpio | limpio | 0 | Tranco, puesto 960 |
| TR-0961 | url | limpio | limpio | 0 | Tranco, puesto 961 |
| TR-0962 | url | limpio | limpio | 0 | Tranco, puesto 962 |
| TR-0963 | url | limpio | limpio | 0 | Tranco, puesto 963 |
| TR-0964 | url | limpio | limpio | 0 | Tranco, puesto 964 |
| TR-0965 | url | limpio | limpio | 0 | Tranco, puesto 965 |
| TR-0966 | url | limpio | limpio | 0 | Tranco, puesto 966 |
| TR-0967 | url | limpio | limpio | 0 | Tranco, puesto 967 |
| TR-0968 | url | limpio | limpio | 0 | Tranco, puesto 968 |
| TR-0969 | url | limpio | limpio | 0 | Tranco, puesto 969 |
| TR-0970 | url | limpio | limpio | 0 | Tranco, puesto 970 |
| TR-0971 | url | limpio | limpio | 0 | Tranco, puesto 971 |
| TR-0972 | url | limpio | limpio | 0 | Tranco, puesto 972 |
| TR-0973 | url | limpio | limpio | 0 | Tranco, puesto 973 |
| TR-0974 | url | limpio | limpio | 0 | Tranco, puesto 974 |
| TR-0975 | url | limpio | limpio | 0 | Tranco, puesto 975 |
| TR-0976 | url | limpio | limpio | 0 | Tranco, puesto 976 |
| TR-0977 | url | limpio | limpio | 0 | Tranco, puesto 977 |
| TR-0978 | url | limpio | limpio | 0 | Tranco, puesto 978 |
| TR-0979 | url | limpio | limpio | 0 | Tranco, puesto 979 |
| TR-0980 | url | limpio | limpio | 0 | Tranco, puesto 980 |
| TR-0981 | url | limpio | limpio | 0 | Tranco, puesto 981 |
| TR-0982 | url | limpio | limpio | 0 | Tranco, puesto 982 |
| TR-0983 | url | limpio | limpio | 0 | Tranco, puesto 983 |
| TR-0984 | url | limpio | limpio | 0 | Tranco, puesto 984 |
| TR-0985 | url | limpio | limpio | 0 | Tranco, puesto 985 |
| TR-0986 | url | limpio | limpio | 0 | Tranco, puesto 986 |
| TR-0987 | url | limpio | limpio | 0 | Tranco, puesto 987 |
| TR-0988 | url | limpio | limpio | 0 | Tranco, puesto 988 |
| TR-0989 | url | limpio | limpio | 0 | Tranco, puesto 989 |
| TR-0990 | url | limpio | limpio | 0 | Tranco, puesto 990 |
| TR-0991 | url | limpio | limpio | 0 | Tranco, puesto 991 |
| TR-0992 | url | limpio | alerta | 30 | Tranco, puesto 992 |
| TR-0993 | url | limpio | limpio | 0 | Tranco, puesto 993 |
| TR-0994 | url | limpio | limpio | 0 | Tranco, puesto 994 |
| TR-0995 | url | limpio | limpio | 0 | Tranco, puesto 995 |
| TR-0996 | url | limpio | limpio | 0 | Tranco, puesto 996 |
| TR-0997 | url | limpio | limpio | 0 | Tranco, puesto 997 |
| TR-0998 | url | limpio | limpio | 0 | Tranco, puesto 998 |
| TR-0999 | url | limpio | limpio | 0 | Tranco, puesto 999 |
| TR-1000 | url | limpio | limpio | 0 | Tranco, puesto 1000 |
| TRD-0001 | dominio | limpio | limpio | 0 | Tranco, puesto 1 |
| TRD-0002 | dominio | limpio | limpio | 0 | Tranco, puesto 2 |
| TRD-0003 | dominio | limpio | limpio | 0 | Tranco, puesto 3 |
| TRD-0004 | dominio | limpio | limpio | 0 | Tranco, puesto 4 |
| TRD-0005 | dominio | limpio | limpio | 0 | Tranco, puesto 5 |
| TRD-0006 | dominio | limpio | limpio | 0 | Tranco, puesto 6 |
| TRD-0007 | dominio | limpio | limpio | 0 | Tranco, puesto 7 |
| TRD-0008 | dominio | limpio | limpio | 0 | Tranco, puesto 8 |
| TRD-0009 | dominio | limpio | limpio | 0 | Tranco, puesto 9 |
| TRD-0010 | dominio | limpio | limpio | 0 | Tranco, puesto 10 |
| TRD-0011 | dominio | limpio | limpio | 0 | Tranco, puesto 11 |
| TRD-0012 | dominio | limpio | limpio | 0 | Tranco, puesto 12 |
| TRD-0013 | dominio | limpio | limpio | 0 | Tranco, puesto 13 |
| TRD-0014 | dominio | limpio | limpio | 0 | Tranco, puesto 14 |
| TRD-0015 | dominio | limpio | limpio | 0 | Tranco, puesto 15 |
| TRD-0016 | dominio | limpio | limpio | 0 | Tranco, puesto 16 |
| TRD-0017 | dominio | limpio | limpio | 0 | Tranco, puesto 17 |
| TRD-0018 | dominio | limpio | limpio | 0 | Tranco, puesto 18 |
| TRD-0019 | dominio | limpio | limpio | 0 | Tranco, puesto 19 |
| TRD-0020 | dominio | limpio | limpio | 15 | Tranco, puesto 20 |
| TRD-0021 | dominio | limpio | limpio | 0 | Tranco, puesto 21 |
| TRD-0022 | dominio | limpio | limpio | 0 | Tranco, puesto 22 |
| TRD-0023 | dominio | limpio | alerta | 30 | Tranco, puesto 23 |
| TRD-0024 | dominio | limpio | alerta | 30 | Tranco, puesto 24 |
| TRD-0025 | dominio | limpio | limpio | 0 | Tranco, puesto 25 |
| TRD-0026 | dominio | limpio | limpio | 0 | Tranco, puesto 26 |
| TRD-0027 | dominio | limpio | limpio | 0 | Tranco, puesto 27 |
| TRD-0028 | dominio | limpio | limpio | 0 | Tranco, puesto 28 |
| TRD-0029 | dominio | limpio | limpio | 0 | Tranco, puesto 29 |
| TRD-0030 | dominio | limpio | limpio | 0 | Tranco, puesto 30 |
| TRD-0031 | dominio | limpio | limpio | 0 | Tranco, puesto 31 |
| TRD-0032 | dominio | limpio | limpio | 0 | Tranco, puesto 32 |
| TRD-0033 | dominio | limpio | limpio | 0 | Tranco, puesto 33 |
| TRD-0034 | dominio | limpio | limpio | 0 | Tranco, puesto 34 |
| TRD-0035 | dominio | limpio | limpio | 0 | Tranco, puesto 35 |
| TRD-0036 | dominio | limpio | limpio | 0 | Tranco, puesto 36 |
| TRD-0037 | dominio | limpio | alerta | 30 | Tranco, puesto 37 |
| TRD-0038 | dominio | limpio | limpio | 0 | Tranco, puesto 38 |
| TRD-0039 | dominio | limpio | limpio | 0 | Tranco, puesto 39 |
| TRD-0040 | dominio | limpio | limpio | 0 | Tranco, puesto 40 |
| TRD-0041 | dominio | limpio | limpio | 0 | Tranco, puesto 41 |
| TRD-0042 | dominio | limpio | limpio | 0 | Tranco, puesto 42 |
| TRD-0043 | dominio | limpio | alerta | 30 | Tranco, puesto 43 |
| TRD-0044 | dominio | limpio | limpio | 0 | Tranco, puesto 44 |
| TRD-0045 | dominio | limpio | limpio | 0 | Tranco, puesto 45 |
| TRD-0046 | dominio | limpio | limpio | 0 | Tranco, puesto 46 |
| TRD-0047 | dominio | limpio | limpio | 0 | Tranco, puesto 47 |
| TRD-0048 | dominio | limpio | limpio | 0 | Tranco, puesto 48 |
| TRD-0049 | dominio | limpio | limpio | 0 | Tranco, puesto 49 |
| TRD-0050 | dominio | limpio | limpio | 0 | Tranco, puesto 50 |
| TRD-0051 | dominio | limpio | limpio | 0 | Tranco, puesto 51 |
| TRD-0052 | dominio | limpio | alerta | 30 | Tranco, puesto 52 |
| TRD-0053 | dominio | limpio | limpio | 0 | Tranco, puesto 53 |
| TRD-0054 | dominio | limpio | limpio | 0 | Tranco, puesto 54 |
| TRD-0055 | dominio | limpio | limpio | 0 | Tranco, puesto 55 |
| TRD-0056 | dominio | limpio | limpio | 0 | Tranco, puesto 56 |
| TRD-0057 | dominio | limpio | limpio | 12 | Tranco, puesto 57 |
| TRD-0058 | dominio | limpio | limpio | 0 | Tranco, puesto 58 |
| TRD-0059 | dominio | limpio | limpio | 0 | Tranco, puesto 59 |
| TRD-0060 | dominio | limpio | limpio | 0 | Tranco, puesto 60 |
| TRD-0061 | dominio | limpio | limpio | 0 | Tranco, puesto 61 |
| TRD-0062 | dominio | limpio | limpio | 0 | Tranco, puesto 62 |
| TRD-0063 | dominio | limpio | limpio | 0 | Tranco, puesto 63 |
| TRD-0064 | dominio | limpio | limpio | 0 | Tranco, puesto 64 |
| TRD-0065 | dominio | limpio | limpio | 0 | Tranco, puesto 65 |
| TRD-0066 | dominio | limpio | limpio | 0 | Tranco, puesto 66 |
| TRD-0067 | dominio | limpio | limpio | 0 | Tranco, puesto 67 |
| TRD-0068 | dominio | limpio | limpio | 0 | Tranco, puesto 68 |
| TRD-0069 | dominio | limpio | alerta | 30 | Tranco, puesto 69 |
| TRD-0070 | dominio | limpio | limpio | 0 | Tranco, puesto 70 |
| TRD-0071 | dominio | limpio | limpio | 0 | Tranco, puesto 71 |
| TRD-0072 | dominio | limpio | limpio | 0 | Tranco, puesto 72 |
| TRD-0073 | dominio | limpio | limpio | 0 | Tranco, puesto 73 |
| TRD-0074 | dominio | limpio | limpio | 0 | Tranco, puesto 74 |
| TRD-0075 | dominio | limpio | limpio | 0 | Tranco, puesto 75 |
| TRD-0076 | dominio | limpio | limpio | 0 | Tranco, puesto 76 |
| TRD-0077 | dominio | limpio | limpio | 0 | Tranco, puesto 77 |
| TRD-0078 | dominio | limpio | alerta | 30 | Tranco, puesto 78 |
| TRD-0079 | dominio | limpio | limpio | 0 | Tranco, puesto 79 |
| TRD-0080 | dominio | limpio | limpio | 0 | Tranco, puesto 80 |
| TRD-0081 | dominio | limpio | limpio | 0 | Tranco, puesto 81 |
| TRD-0082 | dominio | limpio | limpio | 0 | Tranco, puesto 82 |
| TRD-0083 | dominio | limpio | limpio | 0 | Tranco, puesto 83 |
| TRD-0084 | dominio | limpio | limpio | 0 | Tranco, puesto 84 |
| TRD-0085 | dominio | limpio | limpio | 0 | Tranco, puesto 85 |
| TRD-0086 | dominio | limpio | limpio | 0 | Tranco, puesto 86 |
| TRD-0087 | dominio | limpio | limpio | 0 | Tranco, puesto 87 |
| TRD-0088 | dominio | limpio | limpio | 0 | Tranco, puesto 88 |
| TRD-0089 | dominio | limpio | limpio | 0 | Tranco, puesto 89 |
| TRD-0090 | dominio | limpio | limpio | 0 | Tranco, puesto 90 |
| TRD-0091 | dominio | limpio | limpio | 8 | Tranco, puesto 91 |
| TRD-0092 | dominio | limpio | limpio | 0 | Tranco, puesto 92 |
| TRD-0093 | dominio | limpio | limpio | 0 | Tranco, puesto 93 |
| TRD-0094 | dominio | limpio | limpio | 0 | Tranco, puesto 94 |
| TRD-0095 | dominio | limpio | limpio | 0 | Tranco, puesto 95 |
| TRD-0096 | dominio | limpio | limpio | 0 | Tranco, puesto 96 |
| TRD-0097 | dominio | limpio | limpio | 0 | Tranco, puesto 97 |
| TRD-0098 | dominio | limpio | limpio | 8 | Tranco, puesto 98 |
| TRD-0099 | dominio | limpio | limpio | 0 | Tranco, puesto 99 |
| TRD-0100 | dominio | limpio | limpio | 0 | Tranco, puesto 100 |
| TRD-0101 | dominio | limpio | limpio | 0 | Tranco, puesto 101 |
| TRD-0102 | dominio | limpio | limpio | 0 | Tranco, puesto 102 |
| TRD-0103 | dominio | limpio | limpio | 0 | Tranco, puesto 103 |
| TRD-0104 | dominio | limpio | limpio | 0 | Tranco, puesto 104 |
| TRD-0105 | dominio | limpio | limpio | 0 | Tranco, puesto 105 |
| TRD-0106 | dominio | limpio | limpio | 0 | Tranco, puesto 106 |
| TRD-0107 | dominio | limpio | limpio | 0 | Tranco, puesto 107 |
| TRD-0108 | dominio | limpio | limpio | 0 | Tranco, puesto 108 |
| TRD-0109 | dominio | limpio | limpio | 0 | Tranco, puesto 109 |
| TRD-0110 | dominio | limpio | limpio | 0 | Tranco, puesto 110 |
| TRD-0111 | dominio | limpio | limpio | 0 | Tranco, puesto 111 |
| TRD-0112 | dominio | limpio | limpio | 0 | Tranco, puesto 112 |
| TRD-0113 | dominio | limpio | limpio | 0 | Tranco, puesto 113 |
| TRD-0114 | dominio | limpio | limpio | 0 | Tranco, puesto 114 |
| TRD-0115 | dominio | limpio | limpio | 0 | Tranco, puesto 115 |
| TRD-0116 | dominio | limpio | limpio | 0 | Tranco, puesto 116 |
| TRD-0117 | dominio | limpio | limpio | 0 | Tranco, puesto 117 |
| TRD-0118 | dominio | limpio | limpio | 12 | Tranco, puesto 118 |
| TRD-0119 | dominio | limpio | limpio | 0 | Tranco, puesto 119 |
| TRD-0120 | dominio | limpio | limpio | 0 | Tranco, puesto 120 |
| TRD-0121 | dominio | limpio | limpio | 0 | Tranco, puesto 121 |
| TRD-0122 | dominio | limpio | limpio | 0 | Tranco, puesto 122 |
| TRD-0123 | dominio | limpio | limpio | 0 | Tranco, puesto 123 |
| TRD-0124 | dominio | limpio | limpio | 0 | Tranco, puesto 124 |
| TRD-0125 | dominio | limpio | limpio | 0 | Tranco, puesto 125 |
| TRD-0126 | dominio | limpio | limpio | 0 | Tranco, puesto 126 |
| TRD-0127 | dominio | limpio | limpio | 0 | Tranco, puesto 127 |
| TRD-0128 | dominio | limpio | limpio | 8 | Tranco, puesto 128 |
| TRD-0129 | dominio | limpio | limpio | 0 | Tranco, puesto 129 |
| TRD-0130 | dominio | limpio | limpio | 0 | Tranco, puesto 130 |
| TRD-0131 | dominio | limpio | limpio | 0 | Tranco, puesto 131 |
| TRD-0132 | dominio | limpio | limpio | 0 | Tranco, puesto 132 |
| TRD-0133 | dominio | limpio | limpio | 0 | Tranco, puesto 133 |
| TRD-0134 | dominio | limpio | limpio | 0 | Tranco, puesto 134 |
| TRD-0135 | dominio | limpio | limpio | 0 | Tranco, puesto 135 |
| TRD-0136 | dominio | limpio | limpio | 0 | Tranco, puesto 136 |
| TRD-0137 | dominio | limpio | limpio | 0 | Tranco, puesto 137 |
| TRD-0138 | dominio | limpio | limpio | 0 | Tranco, puesto 138 |
| TRD-0139 | dominio | limpio | limpio | 0 | Tranco, puesto 139 |
| TRD-0140 | dominio | limpio | limpio | 0 | Tranco, puesto 140 |
| TRD-0141 | dominio | limpio | limpio | 15 | Tranco, puesto 141 |
| TRD-0142 | dominio | limpio | limpio | 0 | Tranco, puesto 142 |
| TRD-0143 | dominio | limpio | limpio | 0 | Tranco, puesto 143 |
| TRD-0144 | dominio | limpio | alerta | 30 | Tranco, puesto 144 |
| TRD-0145 | dominio | limpio | limpio | 0 | Tranco, puesto 145 |
| TRD-0146 | dominio | limpio | limpio | 0 | Tranco, puesto 146 |
| TRD-0147 | dominio | limpio | limpio | 0 | Tranco, puesto 147 |
| TRD-0148 | dominio | limpio | limpio | 0 | Tranco, puesto 148 |
| TRD-0149 | dominio | limpio | limpio | 0 | Tranco, puesto 149 |
| TRD-0150 | dominio | limpio | limpio | 0 | Tranco, puesto 150 |
| TRD-0151 | dominio | limpio | limpio | 0 | Tranco, puesto 151 |
| TRD-0152 | dominio | limpio | limpio | 0 | Tranco, puesto 152 |
| TRD-0153 | dominio | limpio | limpio | 0 | Tranco, puesto 153 |
| TRD-0154 | dominio | limpio | limpio | 0 | Tranco, puesto 154 |
| TRD-0155 | dominio | limpio | limpio | 15 | Tranco, puesto 155 |
| TRD-0156 | dominio | limpio | limpio | 0 | Tranco, puesto 156 |
| TRD-0157 | dominio | limpio | limpio | 0 | Tranco, puesto 157 |
| TRD-0158 | dominio | limpio | limpio | 0 | Tranco, puesto 158 |
| TRD-0159 | dominio | limpio | limpio | 0 | Tranco, puesto 159 |
| TRD-0160 | dominio | limpio | limpio | 0 | Tranco, puesto 160 |
| TRD-0161 | dominio | limpio | limpio | 0 | Tranco, puesto 161 |
| TRD-0162 | dominio | limpio | limpio | 0 | Tranco, puesto 162 |
| TRD-0163 | dominio | limpio | limpio | 0 | Tranco, puesto 163 |
| TRD-0164 | dominio | limpio | limpio | 0 | Tranco, puesto 164 |
| TRD-0165 | dominio | limpio | limpio | 0 | Tranco, puesto 165 |
| TRD-0166 | dominio | limpio | limpio | 0 | Tranco, puesto 166 |
| TRD-0167 | dominio | limpio | limpio | 0 | Tranco, puesto 167 |
| TRD-0168 | dominio | limpio | limpio | 0 | Tranco, puesto 168 |
| TRD-0169 | dominio | limpio | limpio | 0 | Tranco, puesto 169 |
| TRD-0170 | dominio | limpio | limpio | 0 | Tranco, puesto 170 |
| TRD-0171 | dominio | limpio | limpio | 0 | Tranco, puesto 171 |
| TRD-0172 | dominio | limpio | limpio | 8 | Tranco, puesto 172 |
| TRD-0173 | dominio | limpio | limpio | 0 | Tranco, puesto 173 |
| TRD-0174 | dominio | limpio | limpio | 0 | Tranco, puesto 174 |
| TRD-0175 | dominio | limpio | alerta | 45 | Tranco, puesto 175 |
| TRD-0176 | dominio | limpio | limpio | 0 | Tranco, puesto 176 |
| TRD-0177 | dominio | limpio | limpio | 0 | Tranco, puesto 177 |
| TRD-0178 | dominio | limpio | limpio | 0 | Tranco, puesto 178 |
| TRD-0179 | dominio | limpio | limpio | 0 | Tranco, puesto 179 |
| TRD-0180 | dominio | limpio | limpio | 0 | Tranco, puesto 180 |
| TRD-0181 | dominio | limpio | limpio | 0 | Tranco, puesto 181 |
| TRD-0182 | dominio | limpio | limpio | 0 | Tranco, puesto 182 |
| TRD-0183 | dominio | limpio | limpio | 0 | Tranco, puesto 183 |
| TRD-0184 | dominio | limpio | limpio | 0 | Tranco, puesto 184 |
| TRD-0185 | dominio | limpio | limpio | 0 | Tranco, puesto 185 |
| TRD-0186 | dominio | limpio | limpio | 0 | Tranco, puesto 186 |
| TRD-0187 | dominio | limpio | alerta | 30 | Tranco, puesto 187 |
| TRD-0188 | dominio | limpio | limpio | 0 | Tranco, puesto 188 |
| TRD-0189 | dominio | limpio | limpio | 0 | Tranco, puesto 189 |
| TRD-0190 | dominio | limpio | limpio | 0 | Tranco, puesto 190 |
| TRD-0191 | dominio | limpio | limpio | 0 | Tranco, puesto 191 |
| TRD-0192 | dominio | limpio | limpio | 0 | Tranco, puesto 192 |
| TRD-0193 | dominio | limpio | limpio | 0 | Tranco, puesto 193 |
| TRD-0194 | dominio | limpio | limpio | 0 | Tranco, puesto 194 |
| TRD-0195 | dominio | limpio | limpio | 0 | Tranco, puesto 195 |
| TRD-0196 | dominio | limpio | limpio | 0 | Tranco, puesto 196 |
| TRD-0197 | dominio | limpio | limpio | 0 | Tranco, puesto 197 |
| TRD-0198 | dominio | limpio | limpio | 0 | Tranco, puesto 198 |
| TRD-0199 | dominio | limpio | limpio | 0 | Tranco, puesto 199 |
| TRD-0200 | dominio | limpio | limpio | 0 | Tranco, puesto 200 |
| TRD-0201 | dominio | limpio | limpio | 0 | Tranco, puesto 201 |
| TRD-0202 | dominio | limpio | limpio | 0 | Tranco, puesto 202 |
| TRD-0203 | dominio | limpio | limpio | 0 | Tranco, puesto 203 |
| TRD-0204 | dominio | limpio | limpio | 0 | Tranco, puesto 204 |
| TRD-0205 | dominio | limpio | limpio | 0 | Tranco, puesto 205 |
| TRD-0206 | dominio | limpio | limpio | 0 | Tranco, puesto 206 |
| TRD-0207 | dominio | limpio | limpio | 0 | Tranco, puesto 207 |
| TRD-0208 | dominio | limpio | limpio | 0 | Tranco, puesto 208 |
| TRD-0209 | dominio | limpio | limpio | 0 | Tranco, puesto 209 |
| TRD-0210 | dominio | limpio | limpio | 0 | Tranco, puesto 210 |
| TRD-0211 | dominio | limpio | limpio | 0 | Tranco, puesto 211 |
| TRD-0212 | dominio | limpio | limpio | 0 | Tranco, puesto 212 |
| TRD-0213 | dominio | limpio | limpio | 0 | Tranco, puesto 213 |
| TRD-0214 | dominio | limpio | limpio | 0 | Tranco, puesto 214 |
| TRD-0215 | dominio | limpio | limpio | 0 | Tranco, puesto 215 |
| TRD-0216 | dominio | limpio | limpio | 0 | Tranco, puesto 216 |
| TRD-0217 | dominio | limpio | limpio | 0 | Tranco, puesto 217 |
| TRD-0218 | dominio | limpio | limpio | 0 | Tranco, puesto 218 |
| TRD-0219 | dominio | limpio | limpio | 0 | Tranco, puesto 219 |
| TRD-0220 | dominio | limpio | limpio | 0 | Tranco, puesto 220 |
| TRD-0221 | dominio | limpio | limpio | 0 | Tranco, puesto 221 |
| TRD-0222 | dominio | limpio | limpio | 0 | Tranco, puesto 222 |
| TRD-0223 | dominio | limpio | alerta | 30 | Tranco, puesto 223 |
| TRD-0224 | dominio | limpio | limpio | 0 | Tranco, puesto 224 |
| TRD-0225 | dominio | limpio | alerta | 30 | Tranco, puesto 225 |
| TRD-0226 | dominio | limpio | limpio | 0 | Tranco, puesto 226 |
| TRD-0227 | dominio | limpio | limpio | 0 | Tranco, puesto 227 |
| TRD-0228 | dominio | limpio | limpio | 0 | Tranco, puesto 228 |
| TRD-0229 | dominio | limpio | limpio | 0 | Tranco, puesto 229 |
| TRD-0230 | dominio | limpio | limpio | 0 | Tranco, puesto 230 |
| TRD-0231 | dominio | limpio | limpio | 0 | Tranco, puesto 231 |
| TRD-0232 | dominio | limpio | limpio | 0 | Tranco, puesto 232 |
| TRD-0233 | dominio | limpio | limpio | 0 | Tranco, puesto 233 |
| TRD-0234 | dominio | limpio | limpio | 0 | Tranco, puesto 234 |
| TRD-0235 | dominio | limpio | limpio | 0 | Tranco, puesto 235 |
| TRD-0236 | dominio | limpio | limpio | 0 | Tranco, puesto 236 |
| TRD-0237 | dominio | limpio | limpio | 0 | Tranco, puesto 237 |
| TRD-0238 | dominio | limpio | limpio | 0 | Tranco, puesto 238 |
| TRD-0239 | dominio | limpio | limpio | 0 | Tranco, puesto 239 |
| TRD-0240 | dominio | limpio | limpio | 15 | Tranco, puesto 240 |
| TRD-0241 | dominio | limpio | limpio | 0 | Tranco, puesto 241 |
| TRD-0242 | dominio | limpio | limpio | 0 | Tranco, puesto 242 |
| TRD-0243 | dominio | limpio | alerta | 30 | Tranco, puesto 243 |
| TRD-0244 | dominio | limpio | limpio | 0 | Tranco, puesto 244 |
| TRD-0245 | dominio | limpio | limpio | 0 | Tranco, puesto 245 |
| TRD-0246 | dominio | limpio | limpio | 0 | Tranco, puesto 246 |
| TRD-0247 | dominio | limpio | limpio | 0 | Tranco, puesto 247 |
| TRD-0248 | dominio | limpio | limpio | 15 | Tranco, puesto 248 |
| TRD-0249 | dominio | limpio | limpio | 0 | Tranco, puesto 249 |
| TRD-0250 | dominio | limpio | limpio | 0 | Tranco, puesto 250 |
| TRD-0251 | dominio | limpio | limpio | 0 | Tranco, puesto 251 |
| TRD-0252 | dominio | limpio | limpio | 0 | Tranco, puesto 252 |
| TRD-0253 | dominio | limpio | alerta | 30 | Tranco, puesto 253 |
| TRD-0254 | dominio | limpio | limpio | 0 | Tranco, puesto 254 |
| TRD-0255 | dominio | limpio | limpio | 0 | Tranco, puesto 255 |
| TRD-0256 | dominio | limpio | limpio | 0 | Tranco, puesto 256 |
| TRD-0257 | dominio | limpio | limpio | 0 | Tranco, puesto 257 |
| TRD-0258 | dominio | limpio | limpio | 12 | Tranco, puesto 258 |
| TRD-0259 | dominio | limpio | limpio | 0 | Tranco, puesto 259 |
| TRD-0260 | dominio | limpio | limpio | 0 | Tranco, puesto 260 |
| TRD-0261 | dominio | limpio | limpio | 0 | Tranco, puesto 261 |
| TRD-0262 | dominio | limpio | limpio | 0 | Tranco, puesto 262 |
| TRD-0263 | dominio | limpio | limpio | 15 | Tranco, puesto 263 |
| TRD-0264 | dominio | limpio | limpio | 15 | Tranco, puesto 264 |
| TRD-0265 | dominio | limpio | limpio | 0 | Tranco, puesto 265 |
| TRD-0266 | dominio | limpio | limpio | 0 | Tranco, puesto 266 |
| TRD-0267 | dominio | limpio | limpio | 0 | Tranco, puesto 267 |
| TRD-0268 | dominio | limpio | limpio | 0 | Tranco, puesto 268 |
| TRD-0269 | dominio | limpio | limpio | 0 | Tranco, puesto 269 |
| TRD-0270 | dominio | limpio | limpio | 0 | Tranco, puesto 270 |
| TRD-0271 | dominio | limpio | limpio | 15 | Tranco, puesto 271 |
| TRD-0272 | dominio | limpio | limpio | 0 | Tranco, puesto 272 |
| TRD-0273 | dominio | limpio | limpio | 0 | Tranco, puesto 273 |
| TRD-0274 | dominio | limpio | alerta | 30 | Tranco, puesto 274 |
| TRD-0275 | dominio | limpio | limpio | 0 | Tranco, puesto 275 |
| TRD-0276 | dominio | limpio | limpio | 0 | Tranco, puesto 276 |
| TRD-0277 | dominio | limpio | limpio | 0 | Tranco, puesto 277 |
| TRD-0278 | dominio | limpio | limpio | 8 | Tranco, puesto 278 |
| TRD-0279 | dominio | limpio | limpio | 0 | Tranco, puesto 279 |
| TRD-0280 | dominio | limpio | limpio | 0 | Tranco, puesto 280 |
| TRD-0281 | dominio | limpio | limpio | 0 | Tranco, puesto 281 |
| TRD-0282 | dominio | limpio | limpio | 0 | Tranco, puesto 282 |
| TRD-0283 | dominio | limpio | limpio | 0 | Tranco, puesto 283 |
| TRD-0284 | dominio | limpio | limpio | 0 | Tranco, puesto 284 |
| TRD-0285 | dominio | limpio | limpio | 0 | Tranco, puesto 285 |
| TRD-0286 | dominio | limpio | limpio | 0 | Tranco, puesto 286 |
| TRD-0287 | dominio | limpio | limpio | 0 | Tranco, puesto 287 |
| TRD-0288 | dominio | limpio | limpio | 0 | Tranco, puesto 288 |
| TRD-0289 | dominio | limpio | alerta | 30 | Tranco, puesto 289 |
| TRD-0290 | dominio | limpio | limpio | 0 | Tranco, puesto 290 |
| TRD-0291 | dominio | limpio | limpio | 0 | Tranco, puesto 291 |
| TRD-0292 | dominio | limpio | limpio | 0 | Tranco, puesto 292 |
| TRD-0293 | dominio | limpio | limpio | 0 | Tranco, puesto 293 |
| TRD-0294 | dominio | limpio | limpio | 0 | Tranco, puesto 294 |
| TRD-0295 | dominio | limpio | limpio | 0 | Tranco, puesto 295 |
| TRD-0296 | dominio | limpio | limpio | 0 | Tranco, puesto 296 |
| TRD-0297 | dominio | limpio | limpio | 0 | Tranco, puesto 297 |
| TRD-0298 | dominio | limpio | limpio | 0 | Tranco, puesto 298 |
| TRD-0299 | dominio | limpio | limpio | 0 | Tranco, puesto 299 |
| TRD-0300 | dominio | limpio | limpio | 0 | Tranco, puesto 300 |
| TRD-0301 | dominio | limpio | limpio | 0 | Tranco, puesto 301 |
| TRD-0302 | dominio | limpio | limpio | 0 | Tranco, puesto 302 |
| TRD-0303 | dominio | limpio | limpio | 0 | Tranco, puesto 303 |
| TRD-0304 | dominio | limpio | limpio | 0 | Tranco, puesto 304 |
| TRD-0305 | dominio | limpio | limpio | 0 | Tranco, puesto 305 |
| TRD-0306 | dominio | limpio | limpio | 0 | Tranco, puesto 306 |
| TRD-0307 | dominio | limpio | limpio | 0 | Tranco, puesto 307 |
| TRD-0308 | dominio | limpio | limpio | 0 | Tranco, puesto 308 |
| TRD-0309 | dominio | limpio | alerta | 30 | Tranco, puesto 309 |
| TRD-0310 | dominio | limpio | limpio | 0 | Tranco, puesto 310 |
| TRD-0311 | dominio | limpio | limpio | 0 | Tranco, puesto 311 |
| TRD-0312 | dominio | limpio | limpio | 12 | Tranco, puesto 312 |
| TRD-0313 | dominio | limpio | limpio | 0 | Tranco, puesto 313 |
| TRD-0314 | dominio | limpio | limpio | 0 | Tranco, puesto 314 |
| TRD-0315 | dominio | limpio | limpio | 0 | Tranco, puesto 315 |
| TRD-0316 | dominio | limpio | limpio | 0 | Tranco, puesto 316 |
| TRD-0317 | dominio | limpio | limpio | 0 | Tranco, puesto 317 |
| TRD-0318 | dominio | limpio | limpio | 0 | Tranco, puesto 318 |
| TRD-0319 | dominio | limpio | limpio | 0 | Tranco, puesto 319 |
| TRD-0320 | dominio | limpio | limpio | 0 | Tranco, puesto 320 |
| TRD-0321 | dominio | limpio | limpio | 0 | Tranco, puesto 321 |
| TRD-0322 | dominio | limpio | limpio | 0 | Tranco, puesto 322 |
| TRD-0323 | dominio | limpio | limpio | 0 | Tranco, puesto 323 |
| TRD-0324 | dominio | limpio | limpio | 0 | Tranco, puesto 324 |
| TRD-0325 | dominio | limpio | limpio | 0 | Tranco, puesto 325 |
| TRD-0326 | dominio | limpio | limpio | 0 | Tranco, puesto 326 |
| TRD-0327 | dominio | limpio | limpio | 0 | Tranco, puesto 327 |
| TRD-0328 | dominio | limpio | limpio | 0 | Tranco, puesto 328 |
| TRD-0329 | dominio | limpio | limpio | 0 | Tranco, puesto 329 |
| TRD-0330 | dominio | limpio | limpio | 0 | Tranco, puesto 330 |
| TRD-0331 | dominio | limpio | limpio | 0 | Tranco, puesto 331 |
| TRD-0332 | dominio | limpio | limpio | 0 | Tranco, puesto 332 |
| TRD-0333 | dominio | limpio | limpio | 0 | Tranco, puesto 333 |
| TRD-0334 | dominio | limpio | limpio | 0 | Tranco, puesto 334 |
| TRD-0335 | dominio | limpio | limpio | 0 | Tranco, puesto 335 |
| TRD-0336 | dominio | limpio | limpio | 0 | Tranco, puesto 336 |
| TRD-0337 | dominio | limpio | limpio | 0 | Tranco, puesto 337 |
| TRD-0338 | dominio | limpio | limpio | 0 | Tranco, puesto 338 |
| TRD-0339 | dominio | limpio | limpio | 0 | Tranco, puesto 339 |
| TRD-0340 | dominio | limpio | limpio | 0 | Tranco, puesto 340 |
| TRD-0341 | dominio | limpio | limpio | 15 | Tranco, puesto 341 |
| TRD-0342 | dominio | limpio | limpio | 0 | Tranco, puesto 342 |
| TRD-0343 | dominio | limpio | limpio | 0 | Tranco, puesto 343 |
| TRD-0344 | dominio | limpio | limpio | 0 | Tranco, puesto 344 |
| TRD-0345 | dominio | limpio | limpio | 0 | Tranco, puesto 345 |
| TRD-0346 | dominio | limpio | limpio | 0 | Tranco, puesto 346 |
| TRD-0347 | dominio | limpio | limpio | 0 | Tranco, puesto 347 |
| TRD-0348 | dominio | limpio | limpio | 0 | Tranco, puesto 348 |
| TRD-0349 | dominio | limpio | limpio | 0 | Tranco, puesto 349 |
| TRD-0350 | dominio | limpio | limpio | 0 | Tranco, puesto 350 |
| TRD-0351 | dominio | limpio | limpio | 0 | Tranco, puesto 351 |
| TRD-0352 | dominio | limpio | limpio | 0 | Tranco, puesto 352 |
| TRD-0353 | dominio | limpio | limpio | 0 | Tranco, puesto 353 |
| TRD-0354 | dominio | limpio | limpio | 0 | Tranco, puesto 354 |
| TRD-0355 | dominio | limpio | limpio | 0 | Tranco, puesto 355 |
| TRD-0356 | dominio | limpio | limpio | 0 | Tranco, puesto 356 |
| TRD-0357 | dominio | limpio | limpio | 0 | Tranco, puesto 357 |
| TRD-0358 | dominio | limpio | limpio | 0 | Tranco, puesto 358 |
| TRD-0359 | dominio | limpio | limpio | 0 | Tranco, puesto 359 |
| TRD-0360 | dominio | limpio | limpio | 0 | Tranco, puesto 360 |
| TRD-0361 | dominio | limpio | limpio | 0 | Tranco, puesto 361 |
| TRD-0362 | dominio | limpio | limpio | 0 | Tranco, puesto 362 |
| TRD-0363 | dominio | limpio | limpio | 0 | Tranco, puesto 363 |
| TRD-0364 | dominio | limpio | limpio | 0 | Tranco, puesto 364 |
| TRD-0365 | dominio | limpio | limpio | 0 | Tranco, puesto 365 |
| TRD-0366 | dominio | limpio | limpio | 0 | Tranco, puesto 366 |
| TRD-0367 | dominio | limpio | limpio | 0 | Tranco, puesto 367 |
| TRD-0368 | dominio | limpio | limpio | 0 | Tranco, puesto 368 |
| TRD-0369 | dominio | limpio | limpio | 0 | Tranco, puesto 369 |
| TRD-0370 | dominio | limpio | limpio | 0 | Tranco, puesto 370 |
| TRD-0371 | dominio | limpio | limpio | 0 | Tranco, puesto 371 |
| TRD-0372 | dominio | limpio | limpio | 0 | Tranco, puesto 372 |
| TRD-0373 | dominio | limpio | limpio | 0 | Tranco, puesto 373 |
| TRD-0374 | dominio | limpio | limpio | 0 | Tranco, puesto 374 |
| TRD-0375 | dominio | limpio | limpio | 0 | Tranco, puesto 375 |
| TRD-0376 | dominio | limpio | limpio | 0 | Tranco, puesto 376 |
| TRD-0377 | dominio | limpio | limpio | 0 | Tranco, puesto 377 |
| TRD-0378 | dominio | limpio | limpio | 0 | Tranco, puesto 378 |
| TRD-0379 | dominio | limpio | limpio | 0 | Tranco, puesto 379 |
| TRD-0380 | dominio | limpio | limpio | 0 | Tranco, puesto 380 |
| TRD-0381 | dominio | limpio | limpio | 0 | Tranco, puesto 381 |
| TRD-0382 | dominio | limpio | limpio | 0 | Tranco, puesto 382 |
| TRD-0383 | dominio | limpio | limpio | 0 | Tranco, puesto 383 |
| TRD-0384 | dominio | limpio | alerta | 30 | Tranco, puesto 384 |
| TRD-0385 | dominio | limpio | limpio | 0 | Tranco, puesto 385 |
| TRD-0386 | dominio | limpio | limpio | 8 | Tranco, puesto 386 |
| TRD-0387 | dominio | limpio | limpio | 0 | Tranco, puesto 387 |
| TRD-0388 | dominio | limpio | limpio | 0 | Tranco, puesto 388 |
| TRD-0389 | dominio | limpio | alerta | 30 | Tranco, puesto 389 |
| TRD-0390 | dominio | limpio | limpio | 0 | Tranco, puesto 390 |
| TRD-0391 | dominio | limpio | limpio | 15 | Tranco, puesto 391 |
| TRD-0392 | dominio | limpio | limpio | 0 | Tranco, puesto 392 |
| TRD-0393 | dominio | limpio | limpio | 0 | Tranco, puesto 393 |
| TRD-0394 | dominio | limpio | limpio | 15 | Tranco, puesto 394 |
| TRD-0395 | dominio | limpio | limpio | 0 | Tranco, puesto 395 |
| TRD-0396 | dominio | limpio | limpio | 0 | Tranco, puesto 396 |
| TRD-0397 | dominio | limpio | limpio | 0 | Tranco, puesto 397 |
| TRD-0398 | dominio | limpio | limpio | 0 | Tranco, puesto 398 |
| TRD-0399 | dominio | limpio | limpio | 0 | Tranco, puesto 399 |
| TRD-0400 | dominio | limpio | limpio | 0 | Tranco, puesto 400 |
| TRD-0401 | dominio | limpio | limpio | 0 | Tranco, puesto 401 |
| TRD-0402 | dominio | limpio | limpio | 0 | Tranco, puesto 402 |
| TRD-0403 | dominio | limpio | limpio | 0 | Tranco, puesto 403 |
| TRD-0404 | dominio | limpio | limpio | 0 | Tranco, puesto 404 |
| TRD-0405 | dominio | limpio | limpio | 0 | Tranco, puesto 405 |
| TRD-0406 | dominio | limpio | limpio | 0 | Tranco, puesto 406 |
| TRD-0407 | dominio | limpio | limpio | 0 | Tranco, puesto 407 |
| TRD-0408 | dominio | limpio | limpio | 0 | Tranco, puesto 408 |
| TRD-0409 | dominio | limpio | limpio | 0 | Tranco, puesto 409 |
| TRD-0410 | dominio | limpio | limpio | 0 | Tranco, puesto 410 |
| TRD-0411 | dominio | limpio | limpio | 0 | Tranco, puesto 411 |
| TRD-0412 | dominio | limpio | limpio | 0 | Tranco, puesto 412 |
| TRD-0413 | dominio | limpio | limpio | 0 | Tranco, puesto 413 |
| TRD-0414 | dominio | limpio | limpio | 0 | Tranco, puesto 414 |
| TRD-0415 | dominio | limpio | limpio | 0 | Tranco, puesto 415 |
| TRD-0416 | dominio | limpio | limpio | 0 | Tranco, puesto 416 |
| TRD-0417 | dominio | limpio | limpio | 0 | Tranco, puesto 417 |
| TRD-0418 | dominio | limpio | limpio | 0 | Tranco, puesto 418 |
| TRD-0419 | dominio | limpio | limpio | 0 | Tranco, puesto 419 |
| TRD-0420 | dominio | limpio | limpio | 0 | Tranco, puesto 420 |
| TRD-0421 | dominio | limpio | limpio | 0 | Tranco, puesto 421 |
| TRD-0422 | dominio | limpio | limpio | 0 | Tranco, puesto 422 |
| TRD-0423 | dominio | limpio | limpio | 0 | Tranco, puesto 423 |
| TRD-0424 | dominio | limpio | limpio | 0 | Tranco, puesto 424 |
| TRD-0425 | dominio | limpio | limpio | 0 | Tranco, puesto 425 |
| TRD-0426 | dominio | limpio | limpio | 0 | Tranco, puesto 426 |
| TRD-0427 | dominio | limpio | limpio | 0 | Tranco, puesto 427 |
| TRD-0428 | dominio | limpio | limpio | 0 | Tranco, puesto 428 |
| TRD-0429 | dominio | limpio | limpio | 0 | Tranco, puesto 429 |
| TRD-0430 | dominio | limpio | limpio | 0 | Tranco, puesto 430 |
| TRD-0431 | dominio | limpio | limpio | 15 | Tranco, puesto 431 |
| TRD-0432 | dominio | limpio | limpio | 0 | Tranco, puesto 432 |
| TRD-0433 | dominio | limpio | limpio | 0 | Tranco, puesto 433 |
| TRD-0434 | dominio | limpio | limpio | 0 | Tranco, puesto 434 |
| TRD-0435 | dominio | limpio | limpio | 0 | Tranco, puesto 435 |
| TRD-0436 | dominio | limpio | limpio | 0 | Tranco, puesto 436 |
| TRD-0437 | dominio | limpio | limpio | 0 | Tranco, puesto 437 |
| TRD-0438 | dominio | limpio | limpio | 0 | Tranco, puesto 438 |
| TRD-0439 | dominio | limpio | limpio | 0 | Tranco, puesto 439 |
| TRD-0440 | dominio | limpio | limpio | 0 | Tranco, puesto 440 |
| TRD-0441 | dominio | limpio | limpio | 0 | Tranco, puesto 441 |
| TRD-0442 | dominio | limpio | limpio | 0 | Tranco, puesto 442 |
| TRD-0443 | dominio | limpio | limpio | 0 | Tranco, puesto 443 |
| TRD-0444 | dominio | limpio | limpio | 0 | Tranco, puesto 444 |
| TRD-0445 | dominio | limpio | limpio | 0 | Tranco, puesto 445 |
| TRD-0446 | dominio | limpio | limpio | 0 | Tranco, puesto 446 |
| TRD-0447 | dominio | limpio | limpio | 0 | Tranco, puesto 447 |
| TRD-0448 | dominio | limpio | limpio | 0 | Tranco, puesto 448 |
| TRD-0449 | dominio | limpio | limpio | 0 | Tranco, puesto 449 |
| TRD-0450 | dominio | limpio | limpio | 0 | Tranco, puesto 450 |
| TRD-0451 | dominio | limpio | limpio | 0 | Tranco, puesto 451 |
| TRD-0452 | dominio | limpio | limpio | 0 | Tranco, puesto 452 |
| TRD-0453 | dominio | limpio | limpio | 0 | Tranco, puesto 453 |
| TRD-0454 | dominio | limpio | limpio | 0 | Tranco, puesto 454 |
| TRD-0455 | dominio | limpio | limpio | 0 | Tranco, puesto 455 |
| TRD-0456 | dominio | limpio | limpio | 0 | Tranco, puesto 456 |
| TRD-0457 | dominio | limpio | limpio | 0 | Tranco, puesto 457 |
| TRD-0458 | dominio | limpio | limpio | 0 | Tranco, puesto 458 |
| TRD-0459 | dominio | limpio | limpio | 0 | Tranco, puesto 459 |
| TRD-0460 | dominio | limpio | limpio | 0 | Tranco, puesto 460 |
| TRD-0461 | dominio | limpio | limpio | 0 | Tranco, puesto 461 |
| TRD-0462 | dominio | limpio | limpio | 0 | Tranco, puesto 462 |
| TRD-0463 | dominio | limpio | limpio | 0 | Tranco, puesto 463 |
| TRD-0464 | dominio | limpio | limpio | 0 | Tranco, puesto 464 |
| TRD-0465 | dominio | limpio | limpio | 0 | Tranco, puesto 465 |
| TRD-0466 | dominio | limpio | limpio | 0 | Tranco, puesto 466 |
| TRD-0467 | dominio | limpio | limpio | 0 | Tranco, puesto 467 |
| TRD-0468 | dominio | limpio | limpio | 15 | Tranco, puesto 468 |
| TRD-0469 | dominio | limpio | limpio | 0 | Tranco, puesto 469 |
| TRD-0470 | dominio | limpio | limpio | 0 | Tranco, puesto 470 |
| TRD-0471 | dominio | limpio | limpio | 0 | Tranco, puesto 471 |
| TRD-0472 | dominio | limpio | limpio | 0 | Tranco, puesto 472 |
| TRD-0473 | dominio | limpio | limpio | 0 | Tranco, puesto 473 |
| TRD-0474 | dominio | limpio | limpio | 0 | Tranco, puesto 474 |
| TRD-0475 | dominio | limpio | limpio | 0 | Tranco, puesto 475 |
| TRD-0476 | dominio | limpio | limpio | 0 | Tranco, puesto 476 |
| TRD-0477 | dominio | limpio | limpio | 0 | Tranco, puesto 477 |
| TRD-0478 | dominio | limpio | limpio | 0 | Tranco, puesto 478 |
| TRD-0479 | dominio | limpio | limpio | 0 | Tranco, puesto 479 |
| TRD-0480 | dominio | limpio | limpio | 0 | Tranco, puesto 480 |
| TRD-0481 | dominio | limpio | limpio | 0 | Tranco, puesto 481 |
| TRD-0482 | dominio | limpio | limpio | 0 | Tranco, puesto 482 |
| TRD-0483 | dominio | limpio | limpio | 0 | Tranco, puesto 483 |
| TRD-0484 | dominio | limpio | limpio | 0 | Tranco, puesto 484 |
| TRD-0485 | dominio | limpio | limpio | 0 | Tranco, puesto 485 |
| TRD-0486 | dominio | limpio | limpio | 15 | Tranco, puesto 486 |
| TRD-0487 | dominio | limpio | limpio | 0 | Tranco, puesto 487 |
| TRD-0488 | dominio | limpio | limpio | 0 | Tranco, puesto 488 |
| TRD-0489 | dominio | limpio | limpio | 0 | Tranco, puesto 489 |
| TRD-0490 | dominio | limpio | limpio | 0 | Tranco, puesto 490 |
| TRD-0491 | dominio | limpio | limpio | 0 | Tranco, puesto 491 |
| TRD-0492 | dominio | limpio | alerta | 30 | Tranco, puesto 492 |
| TRD-0493 | dominio | limpio | limpio | 0 | Tranco, puesto 493 |
| TRD-0494 | dominio | limpio | limpio | 0 | Tranco, puesto 494 |
| TRD-0495 | dominio | limpio | limpio | 0 | Tranco, puesto 495 |
| TRD-0496 | dominio | limpio | limpio | 0 | Tranco, puesto 496 |
| TRD-0497 | dominio | limpio | limpio | 0 | Tranco, puesto 497 |
| TRD-0498 | dominio | limpio | limpio | 0 | Tranco, puesto 498 |
| TRD-0499 | dominio | limpio | limpio | 0 | Tranco, puesto 499 |
| TRD-0500 | dominio | limpio | limpio | 0 | Tranco, puesto 500 |
| TRD-0501 | dominio | limpio | limpio | 0 | Tranco, puesto 501 |
| TRD-0502 | dominio | limpio | limpio | 0 | Tranco, puesto 502 |
| TRD-0503 | dominio | limpio | limpio | 0 | Tranco, puesto 503 |
| TRD-0504 | dominio | limpio | limpio | 0 | Tranco, puesto 504 |
| TRD-0505 | dominio | limpio | limpio | 0 | Tranco, puesto 505 |
| TRD-0506 | dominio | limpio | limpio | 0 | Tranco, puesto 506 |
| TRD-0507 | dominio | limpio | limpio | 0 | Tranco, puesto 507 |
| TRD-0508 | dominio | limpio | limpio | 0 | Tranco, puesto 508 |
| TRD-0509 | dominio | limpio | limpio | 0 | Tranco, puesto 509 |
| TRD-0510 | dominio | limpio | limpio | 0 | Tranco, puesto 510 |
| TRD-0511 | dominio | limpio | limpio | 0 | Tranco, puesto 511 |
| TRD-0512 | dominio | limpio | limpio | 0 | Tranco, puesto 512 |
| TRD-0513 | dominio | limpio | limpio | 0 | Tranco, puesto 513 |
| TRD-0514 | dominio | limpio | limpio | 0 | Tranco, puesto 514 |
| TRD-0515 | dominio | limpio | limpio | 0 | Tranco, puesto 515 |
| TRD-0516 | dominio | limpio | limpio | 0 | Tranco, puesto 516 |
| TRD-0517 | dominio | limpio | limpio | 0 | Tranco, puesto 517 |
| TRD-0518 | dominio | limpio | limpio | 0 | Tranco, puesto 518 |
| TRD-0519 | dominio | limpio | limpio | 0 | Tranco, puesto 519 |
| TRD-0520 | dominio | limpio | limpio | 0 | Tranco, puesto 520 |
| TRD-0521 | dominio | limpio | alerta | 30 | Tranco, puesto 521 |
| TRD-0522 | dominio | limpio | limpio | 0 | Tranco, puesto 522 |
| TRD-0523 | dominio | limpio | limpio | 0 | Tranco, puesto 523 |
| TRD-0524 | dominio | limpio | limpio | 0 | Tranco, puesto 524 |
| TRD-0525 | dominio | limpio | limpio | 0 | Tranco, puesto 525 |
| TRD-0526 | dominio | limpio | limpio | 0 | Tranco, puesto 526 |
| TRD-0527 | dominio | limpio | limpio | 0 | Tranco, puesto 527 |
| TRD-0528 | dominio | limpio | limpio | 0 | Tranco, puesto 528 |
| TRD-0529 | dominio | limpio | limpio | 0 | Tranco, puesto 529 |
| TRD-0530 | dominio | limpio | limpio | 0 | Tranco, puesto 530 |
| TRD-0531 | dominio | limpio | limpio | 0 | Tranco, puesto 531 |
| TRD-0532 | dominio | limpio | limpio | 0 | Tranco, puesto 532 |
| TRD-0533 | dominio | limpio | limpio | 0 | Tranco, puesto 533 |
| TRD-0534 | dominio | limpio | limpio | 0 | Tranco, puesto 534 |
| TRD-0535 | dominio | limpio | limpio | 0 | Tranco, puesto 535 |
| TRD-0536 | dominio | limpio | limpio | 0 | Tranco, puesto 536 |
| TRD-0537 | dominio | limpio | limpio | 0 | Tranco, puesto 537 |
| TRD-0538 | dominio | limpio | limpio | 0 | Tranco, puesto 538 |
| TRD-0539 | dominio | limpio | limpio | 0 | Tranco, puesto 539 |
| TRD-0540 | dominio | limpio | limpio | 0 | Tranco, puesto 540 |
| TRD-0541 | dominio | limpio | limpio | 0 | Tranco, puesto 541 |
| TRD-0542 | dominio | limpio | limpio | 0 | Tranco, puesto 542 |
| TRD-0543 | dominio | limpio | limpio | 0 | Tranco, puesto 543 |
| TRD-0544 | dominio | limpio | limpio | 0 | Tranco, puesto 544 |
| TRD-0545 | dominio | limpio | limpio | 0 | Tranco, puesto 545 |
| TRD-0546 | dominio | limpio | limpio | 0 | Tranco, puesto 546 |
| TRD-0547 | dominio | limpio | limpio | 0 | Tranco, puesto 547 |
| TRD-0548 | dominio | limpio | limpio | 0 | Tranco, puesto 548 |
| TRD-0549 | dominio | limpio | limpio | 0 | Tranco, puesto 549 |
| TRD-0550 | dominio | limpio | limpio | 0 | Tranco, puesto 550 |
| TRD-0551 | dominio | limpio | limpio | 0 | Tranco, puesto 551 |
| TRD-0552 | dominio | limpio | limpio | 0 | Tranco, puesto 552 |
| TRD-0553 | dominio | limpio | limpio | 0 | Tranco, puesto 553 |
| TRD-0554 | dominio | limpio | limpio | 0 | Tranco, puesto 554 |
| TRD-0555 | dominio | limpio | limpio | 0 | Tranco, puesto 555 |
| TRD-0556 | dominio | limpio | limpio | 0 | Tranco, puesto 556 |
| TRD-0557 | dominio | limpio | limpio | 0 | Tranco, puesto 557 |
| TRD-0558 | dominio | limpio | limpio | 0 | Tranco, puesto 558 |
| TRD-0559 | dominio | limpio | limpio | 0 | Tranco, puesto 559 |
| TRD-0560 | dominio | limpio | limpio | 0 | Tranco, puesto 560 |
| TRD-0561 | dominio | limpio | limpio | 0 | Tranco, puesto 561 |
| TRD-0562 | dominio | limpio | limpio | 0 | Tranco, puesto 562 |
| TRD-0563 | dominio | limpio | limpio | 0 | Tranco, puesto 563 |
| TRD-0564 | dominio | limpio | limpio | 0 | Tranco, puesto 564 |
| TRD-0565 | dominio | limpio | limpio | 0 | Tranco, puesto 565 |
| TRD-0566 | dominio | limpio | limpio | 0 | Tranco, puesto 566 |
| TRD-0567 | dominio | limpio | limpio | 0 | Tranco, puesto 567 |
| TRD-0568 | dominio | limpio | limpio | 0 | Tranco, puesto 568 |
| TRD-0569 | dominio | limpio | limpio | 0 | Tranco, puesto 569 |
| TRD-0570 | dominio | limpio | limpio | 0 | Tranco, puesto 570 |
| TRD-0571 | dominio | limpio | limpio | 0 | Tranco, puesto 571 |
| TRD-0572 | dominio | limpio | limpio | 0 | Tranco, puesto 572 |
| TRD-0573 | dominio | limpio | limpio | 0 | Tranco, puesto 573 |
| TRD-0574 | dominio | limpio | limpio | 0 | Tranco, puesto 574 |
| TRD-0575 | dominio | limpio | limpio | 0 | Tranco, puesto 575 |
| TRD-0576 | dominio | limpio | limpio | 0 | Tranco, puesto 576 |
| TRD-0577 | dominio | limpio | limpio | 0 | Tranco, puesto 577 |
| TRD-0578 | dominio | limpio | limpio | 0 | Tranco, puesto 578 |
| TRD-0579 | dominio | limpio | limpio | 0 | Tranco, puesto 579 |
| TRD-0580 | dominio | limpio | limpio | 0 | Tranco, puesto 580 |
| TRD-0581 | dominio | limpio | limpio | 0 | Tranco, puesto 581 |
| TRD-0582 | dominio | limpio | limpio | 0 | Tranco, puesto 582 |
| TRD-0583 | dominio | limpio | limpio | 0 | Tranco, puesto 583 |
| TRD-0584 | dominio | limpio | limpio | 0 | Tranco, puesto 584 |
| TRD-0585 | dominio | limpio | limpio | 0 | Tranco, puesto 585 |
| TRD-0586 | dominio | limpio | limpio | 0 | Tranco, puesto 586 |
| TRD-0587 | dominio | limpio | limpio | 0 | Tranco, puesto 587 |
| TRD-0588 | dominio | limpio | limpio | 0 | Tranco, puesto 588 |
| TRD-0589 | dominio | limpio | limpio | 0 | Tranco, puesto 589 |
| TRD-0590 | dominio | limpio | limpio | 0 | Tranco, puesto 590 |
| TRD-0591 | dominio | limpio | limpio | 0 | Tranco, puesto 591 |
| TRD-0592 | dominio | limpio | limpio | 0 | Tranco, puesto 592 |
| TRD-0593 | dominio | limpio | limpio | 0 | Tranco, puesto 593 |
| TRD-0594 | dominio | limpio | limpio | 0 | Tranco, puesto 594 |
| TRD-0595 | dominio | limpio | limpio | 0 | Tranco, puesto 595 |
| TRD-0596 | dominio | limpio | limpio | 0 | Tranco, puesto 596 |
| TRD-0597 | dominio | limpio | limpio | 0 | Tranco, puesto 597 |
| TRD-0598 | dominio | limpio | limpio | 0 | Tranco, puesto 598 |
| TRD-0599 | dominio | limpio | limpio | 0 | Tranco, puesto 599 |
| TRD-0600 | dominio | limpio | limpio | 0 | Tranco, puesto 600 |
| TRD-0601 | dominio | limpio | limpio | 0 | Tranco, puesto 601 |
| TRD-0602 | dominio | limpio | limpio | 0 | Tranco, puesto 602 |
| TRD-0603 | dominio | limpio | limpio | 0 | Tranco, puesto 603 |
| TRD-0604 | dominio | limpio | limpio | 0 | Tranco, puesto 604 |
| TRD-0605 | dominio | limpio | limpio | 0 | Tranco, puesto 605 |
| TRD-0606 | dominio | limpio | limpio | 0 | Tranco, puesto 606 |
| TRD-0607 | dominio | limpio | limpio | 0 | Tranco, puesto 607 |
| TRD-0608 | dominio | limpio | limpio | 0 | Tranco, puesto 608 |
| TRD-0609 | dominio | limpio | limpio | 0 | Tranco, puesto 609 |
| TRD-0610 | dominio | limpio | limpio | 0 | Tranco, puesto 610 |
| TRD-0611 | dominio | limpio | limpio | 0 | Tranco, puesto 611 |
| TRD-0612 | dominio | limpio | limpio | 0 | Tranco, puesto 612 |
| TRD-0613 | dominio | limpio | limpio | 0 | Tranco, puesto 613 |
| TRD-0614 | dominio | limpio | limpio | 0 | Tranco, puesto 614 |
| TRD-0615 | dominio | limpio | limpio | 0 | Tranco, puesto 615 |
| TRD-0616 | dominio | limpio | limpio | 0 | Tranco, puesto 616 |
| TRD-0617 | dominio | limpio | limpio | 0 | Tranco, puesto 617 |
| TRD-0618 | dominio | limpio | limpio | 0 | Tranco, puesto 618 |
| TRD-0619 | dominio | limpio | limpio | 0 | Tranco, puesto 619 |
| TRD-0620 | dominio | limpio | limpio | 0 | Tranco, puesto 620 |
| TRD-0621 | dominio | limpio | limpio | 0 | Tranco, puesto 621 |
| TRD-0622 | dominio | limpio | limpio | 0 | Tranco, puesto 622 |
| TRD-0623 | dominio | limpio | limpio | 0 | Tranco, puesto 623 |
| TRD-0624 | dominio | limpio | limpio | 0 | Tranco, puesto 624 |
| TRD-0625 | dominio | limpio | limpio | 0 | Tranco, puesto 625 |
| TRD-0626 | dominio | limpio | limpio | 0 | Tranco, puesto 626 |
| TRD-0627 | dominio | limpio | limpio | 0 | Tranco, puesto 627 |
| TRD-0628 | dominio | limpio | limpio | 0 | Tranco, puesto 628 |
| TRD-0629 | dominio | limpio | limpio | 0 | Tranco, puesto 629 |
| TRD-0630 | dominio | limpio | limpio | 0 | Tranco, puesto 630 |
| TRD-0631 | dominio | limpio | limpio | 15 | Tranco, puesto 631 |
| TRD-0632 | dominio | limpio | limpio | 0 | Tranco, puesto 632 |
| TRD-0633 | dominio | limpio | limpio | 0 | Tranco, puesto 633 |
| TRD-0634 | dominio | limpio | limpio | 0 | Tranco, puesto 634 |
| TRD-0635 | dominio | limpio | limpio | 0 | Tranco, puesto 635 |
| TRD-0636 | dominio | limpio | limpio | 0 | Tranco, puesto 636 |
| TRD-0637 | dominio | limpio | limpio | 0 | Tranco, puesto 637 |
| TRD-0638 | dominio | limpio | limpio | 0 | Tranco, puesto 638 |
| TRD-0639 | dominio | limpio | limpio | 0 | Tranco, puesto 639 |
| TRD-0640 | dominio | limpio | limpio | 0 | Tranco, puesto 640 |
| TRD-0641 | dominio | limpio | limpio | 0 | Tranco, puesto 641 |
| TRD-0642 | dominio | limpio | limpio | 0 | Tranco, puesto 642 |
| TRD-0643 | dominio | limpio | limpio | 0 | Tranco, puesto 643 |
| TRD-0644 | dominio | limpio | limpio | 0 | Tranco, puesto 644 |
| TRD-0645 | dominio | limpio | limpio | 0 | Tranco, puesto 645 |
| TRD-0646 | dominio | limpio | limpio | 0 | Tranco, puesto 646 |
| TRD-0647 | dominio | limpio | limpio | 0 | Tranco, puesto 647 |
| TRD-0648 | dominio | limpio | limpio | 0 | Tranco, puesto 648 |
| TRD-0649 | dominio | limpio | limpio | 0 | Tranco, puesto 649 |
| TRD-0650 | dominio | limpio | limpio | 0 | Tranco, puesto 650 |
| TRD-0651 | dominio | limpio | limpio | 0 | Tranco, puesto 651 |
| TRD-0652 | dominio | limpio | limpio | 0 | Tranco, puesto 652 |
| TRD-0653 | dominio | limpio | limpio | 0 | Tranco, puesto 653 |
| TRD-0654 | dominio | limpio | limpio | 0 | Tranco, puesto 654 |
| TRD-0655 | dominio | limpio | limpio | 0 | Tranco, puesto 655 |
| TRD-0656 | dominio | limpio | limpio | 0 | Tranco, puesto 656 |
| TRD-0657 | dominio | limpio | limpio | 0 | Tranco, puesto 657 |
| TRD-0658 | dominio | limpio | limpio | 0 | Tranco, puesto 658 |
| TRD-0659 | dominio | limpio | limpio | 0 | Tranco, puesto 659 |
| TRD-0660 | dominio | limpio | limpio | 0 | Tranco, puesto 660 |
| TRD-0661 | dominio | limpio | limpio | 0 | Tranco, puesto 661 |
| TRD-0662 | dominio | limpio | limpio | 0 | Tranco, puesto 662 |
| TRD-0663 | dominio | limpio | limpio | 0 | Tranco, puesto 663 |
| TRD-0664 | dominio | limpio | limpio | 0 | Tranco, puesto 664 |
| TRD-0665 | dominio | limpio | limpio | 0 | Tranco, puesto 665 |
| TRD-0666 | dominio | limpio | limpio | 0 | Tranco, puesto 666 |
| TRD-0667 | dominio | limpio | limpio | 0 | Tranco, puesto 667 |
| TRD-0668 | dominio | limpio | limpio | 0 | Tranco, puesto 668 |
| TRD-0669 | dominio | limpio | limpio | 0 | Tranco, puesto 669 |
| TRD-0670 | dominio | limpio | limpio | 0 | Tranco, puesto 670 |
| TRD-0671 | dominio | limpio | limpio | 0 | Tranco, puesto 671 |
| TRD-0672 | dominio | limpio | limpio | 0 | Tranco, puesto 672 |
| TRD-0673 | dominio | limpio | limpio | 0 | Tranco, puesto 673 |
| TRD-0674 | dominio | limpio | limpio | 0 | Tranco, puesto 674 |
| TRD-0675 | dominio | limpio | limpio | 0 | Tranco, puesto 675 |
| TRD-0676 | dominio | limpio | limpio | 0 | Tranco, puesto 676 |
| TRD-0677 | dominio | limpio | limpio | 0 | Tranco, puesto 677 |
| TRD-0678 | dominio | limpio | limpio | 0 | Tranco, puesto 678 |
| TRD-0679 | dominio | limpio | limpio | 0 | Tranco, puesto 679 |
| TRD-0680 | dominio | limpio | limpio | 0 | Tranco, puesto 680 |
| TRD-0681 | dominio | limpio | limpio | 0 | Tranco, puesto 681 |
| TRD-0682 | dominio | limpio | limpio | 0 | Tranco, puesto 682 |
| TRD-0683 | dominio | limpio | limpio | 0 | Tranco, puesto 683 |
| TRD-0684 | dominio | limpio | limpio | 0 | Tranco, puesto 684 |
| TRD-0685 | dominio | limpio | limpio | 0 | Tranco, puesto 685 |
| TRD-0686 | dominio | limpio | limpio | 0 | Tranco, puesto 686 |
| TRD-0687 | dominio | limpio | limpio | 0 | Tranco, puesto 687 |
| TRD-0688 | dominio | limpio | limpio | 0 | Tranco, puesto 688 |
| TRD-0689 | dominio | limpio | limpio | 0 | Tranco, puesto 689 |
| TRD-0690 | dominio | limpio | limpio | 0 | Tranco, puesto 690 |
| TRD-0691 | dominio | limpio | limpio | 0 | Tranco, puesto 691 |
| TRD-0692 | dominio | limpio | limpio | 0 | Tranco, puesto 692 |
| TRD-0693 | dominio | limpio | limpio | 0 | Tranco, puesto 693 |
| TRD-0694 | dominio | limpio | limpio | 0 | Tranco, puesto 694 |
| TRD-0695 | dominio | limpio | limpio | 0 | Tranco, puesto 695 |
| TRD-0696 | dominio | limpio | limpio | 0 | Tranco, puesto 696 |
| TRD-0697 | dominio | limpio | limpio | 0 | Tranco, puesto 697 |
| TRD-0698 | dominio | limpio | limpio | 0 | Tranco, puesto 698 |
| TRD-0699 | dominio | limpio | limpio | 0 | Tranco, puesto 699 |
| TRD-0700 | dominio | limpio | limpio | 0 | Tranco, puesto 700 |
| TRD-0701 | dominio | limpio | limpio | 0 | Tranco, puesto 701 |
| TRD-0702 | dominio | limpio | limpio | 0 | Tranco, puesto 702 |
| TRD-0703 | dominio | limpio | limpio | 0 | Tranco, puesto 703 |
| TRD-0704 | dominio | limpio | limpio | 0 | Tranco, puesto 704 |
| TRD-0705 | dominio | limpio | limpio | 0 | Tranco, puesto 705 |
| TRD-0706 | dominio | limpio | limpio | 0 | Tranco, puesto 706 |
| TRD-0707 | dominio | limpio | limpio | 0 | Tranco, puesto 707 |
| TRD-0708 | dominio | limpio | limpio | 0 | Tranco, puesto 708 |
| TRD-0709 | dominio | limpio | limpio | 0 | Tranco, puesto 709 |
| TRD-0710 | dominio | limpio | limpio | 0 | Tranco, puesto 710 |
| TRD-0711 | dominio | limpio | limpio | 0 | Tranco, puesto 711 |
| TRD-0712 | dominio | limpio | limpio | 0 | Tranco, puesto 712 |
| TRD-0713 | dominio | limpio | limpio | 0 | Tranco, puesto 713 |
| TRD-0714 | dominio | limpio | limpio | 0 | Tranco, puesto 714 |
| TRD-0715 | dominio | limpio | limpio | 0 | Tranco, puesto 715 |
| TRD-0716 | dominio | limpio | limpio | 0 | Tranco, puesto 716 |
| TRD-0717 | dominio | limpio | limpio | 0 | Tranco, puesto 717 |
| TRD-0718 | dominio | limpio | limpio | 0 | Tranco, puesto 718 |
| TRD-0719 | dominio | limpio | limpio | 0 | Tranco, puesto 719 |
| TRD-0720 | dominio | limpio | limpio | 0 | Tranco, puesto 720 |
| TRD-0721 | dominio | limpio | limpio | 0 | Tranco, puesto 721 |
| TRD-0722 | dominio | limpio | limpio | 0 | Tranco, puesto 722 |
| TRD-0723 | dominio | limpio | limpio | 0 | Tranco, puesto 723 |
| TRD-0724 | dominio | limpio | limpio | 0 | Tranco, puesto 724 |
| TRD-0725 | dominio | limpio | limpio | 0 | Tranco, puesto 725 |
| TRD-0726 | dominio | limpio | limpio | 0 | Tranco, puesto 726 |
| TRD-0727 | dominio | limpio | limpio | 0 | Tranco, puesto 727 |
| TRD-0728 | dominio | limpio | limpio | 0 | Tranco, puesto 728 |
| TRD-0729 | dominio | limpio | limpio | 0 | Tranco, puesto 729 |
| TRD-0730 | dominio | limpio | limpio | 0 | Tranco, puesto 730 |
| TRD-0731 | dominio | limpio | limpio | 0 | Tranco, puesto 731 |
| TRD-0732 | dominio | limpio | limpio | 0 | Tranco, puesto 732 |
| TRD-0733 | dominio | limpio | limpio | 0 | Tranco, puesto 733 |
| TRD-0734 | dominio | limpio | limpio | 0 | Tranco, puesto 734 |
| TRD-0735 | dominio | limpio | limpio | 0 | Tranco, puesto 735 |
| TRD-0736 | dominio | limpio | limpio | 0 | Tranco, puesto 736 |
| TRD-0737 | dominio | limpio | limpio | 0 | Tranco, puesto 737 |
| TRD-0738 | dominio | limpio | limpio | 0 | Tranco, puesto 738 |
| TRD-0739 | dominio | limpio | limpio | 0 | Tranco, puesto 739 |
| TRD-0740 | dominio | limpio | limpio | 0 | Tranco, puesto 740 |
| TRD-0741 | dominio | limpio | limpio | 0 | Tranco, puesto 741 |
| TRD-0742 | dominio | limpio | limpio | 0 | Tranco, puesto 742 |
| TRD-0743 | dominio | limpio | limpio | 0 | Tranco, puesto 743 |
| TRD-0744 | dominio | limpio | limpio | 0 | Tranco, puesto 744 |
| TRD-0745 | dominio | limpio | limpio | 0 | Tranco, puesto 745 |
| TRD-0746 | dominio | limpio | limpio | 0 | Tranco, puesto 746 |
| TRD-0747 | dominio | limpio | limpio | 0 | Tranco, puesto 747 |
| TRD-0748 | dominio | limpio | limpio | 0 | Tranco, puesto 748 |
| TRD-0749 | dominio | limpio | limpio | 0 | Tranco, puesto 749 |
| TRD-0750 | dominio | limpio | limpio | 0 | Tranco, puesto 750 |
| TRD-0751 | dominio | limpio | limpio | 0 | Tranco, puesto 751 |
| TRD-0752 | dominio | limpio | limpio | 0 | Tranco, puesto 752 |
| TRD-0753 | dominio | limpio | limpio | 0 | Tranco, puesto 753 |
| TRD-0754 | dominio | limpio | limpio | 0 | Tranco, puesto 754 |
| TRD-0755 | dominio | limpio | limpio | 0 | Tranco, puesto 755 |
| TRD-0756 | dominio | limpio | limpio | 0 | Tranco, puesto 756 |
| TRD-0757 | dominio | limpio | limpio | 0 | Tranco, puesto 757 |
| TRD-0758 | dominio | limpio | limpio | 0 | Tranco, puesto 758 |
| TRD-0759 | dominio | limpio | limpio | 0 | Tranco, puesto 759 |
| TRD-0760 | dominio | limpio | limpio | 0 | Tranco, puesto 760 |
| TRD-0761 | dominio | limpio | limpio | 0 | Tranco, puesto 761 |
| TRD-0762 | dominio | limpio | limpio | 0 | Tranco, puesto 762 |
| TRD-0763 | dominio | limpio | limpio | 0 | Tranco, puesto 763 |
| TRD-0764 | dominio | limpio | limpio | 8 | Tranco, puesto 764 |
| TRD-0765 | dominio | limpio | limpio | 0 | Tranco, puesto 765 |
| TRD-0766 | dominio | limpio | limpio | 0 | Tranco, puesto 766 |
| TRD-0767 | dominio | limpio | alerta | 30 | Tranco, puesto 767 |
| TRD-0768 | dominio | limpio | limpio | 0 | Tranco, puesto 768 |
| TRD-0769 | dominio | limpio | limpio | 0 | Tranco, puesto 769 |
| TRD-0770 | dominio | limpio | limpio | 0 | Tranco, puesto 770 |
| TRD-0771 | dominio | limpio | limpio | 0 | Tranco, puesto 771 |
| TRD-0772 | dominio | limpio | limpio | 0 | Tranco, puesto 772 |
| TRD-0773 | dominio | limpio | alerta | 30 | Tranco, puesto 773 |
| TRD-0774 | dominio | limpio | limpio | 0 | Tranco, puesto 774 |
| TRD-0775 | dominio | limpio | limpio | 0 | Tranco, puesto 775 |
| TRD-0776 | dominio | limpio | limpio | 0 | Tranco, puesto 776 |
| TRD-0777 | dominio | limpio | limpio | 0 | Tranco, puesto 777 |
| TRD-0778 | dominio | limpio | limpio | 0 | Tranco, puesto 778 |
| TRD-0779 | dominio | limpio | limpio | 0 | Tranco, puesto 779 |
| TRD-0780 | dominio | limpio | limpio | 0 | Tranco, puesto 780 |
| TRD-0781 | dominio | limpio | limpio | 0 | Tranco, puesto 781 |
| TRD-0782 | dominio | limpio | limpio | 0 | Tranco, puesto 782 |
| TRD-0783 | dominio | limpio | limpio | 0 | Tranco, puesto 783 |
| TRD-0784 | dominio | limpio | limpio | 0 | Tranco, puesto 784 |
| TRD-0785 | dominio | limpio | limpio | 0 | Tranco, puesto 785 |
| TRD-0786 | dominio | limpio | limpio | 0 | Tranco, puesto 786 |
| TRD-0787 | dominio | limpio | limpio | 0 | Tranco, puesto 787 |
| TRD-0788 | dominio | limpio | limpio | 0 | Tranco, puesto 788 |
| TRD-0789 | dominio | limpio | limpio | 0 | Tranco, puesto 789 |
| TRD-0790 | dominio | limpio | limpio | 0 | Tranco, puesto 790 |
| TRD-0791 | dominio | limpio | limpio | 0 | Tranco, puesto 791 |
| TRD-0792 | dominio | limpio | limpio | 0 | Tranco, puesto 792 |
| TRD-0793 | dominio | limpio | limpio | 0 | Tranco, puesto 793 |
| TRD-0794 | dominio | limpio | limpio | 0 | Tranco, puesto 794 |
| TRD-0795 | dominio | limpio | limpio | 0 | Tranco, puesto 795 |
| TRD-0796 | dominio | limpio | limpio | 0 | Tranco, puesto 796 |
| TRD-0797 | dominio | limpio | limpio | 0 | Tranco, puesto 797 |
| TRD-0798 | dominio | limpio | limpio | 0 | Tranco, puesto 798 |
| TRD-0799 | dominio | limpio | limpio | 0 | Tranco, puesto 799 |
| TRD-0800 | dominio | limpio | limpio | 0 | Tranco, puesto 800 |
| TRD-0801 | dominio | limpio | limpio | 0 | Tranco, puesto 801 |
| TRD-0802 | dominio | limpio | limpio | 0 | Tranco, puesto 802 |
| TRD-0803 | dominio | limpio | limpio | 0 | Tranco, puesto 803 |
| TRD-0804 | dominio | limpio | limpio | 8 | Tranco, puesto 804 |
| TRD-0805 | dominio | limpio | limpio | 0 | Tranco, puesto 805 |
| TRD-0806 | dominio | limpio | limpio | 0 | Tranco, puesto 806 |
| TRD-0807 | dominio | limpio | limpio | 0 | Tranco, puesto 807 |
| TRD-0808 | dominio | limpio | limpio | 0 | Tranco, puesto 808 |
| TRD-0809 | dominio | limpio | limpio | 0 | Tranco, puesto 809 |
| TRD-0810 | dominio | limpio | limpio | 0 | Tranco, puesto 810 |
| TRD-0811 | dominio | limpio | limpio | 0 | Tranco, puesto 811 |
| TRD-0812 | dominio | limpio | limpio | 0 | Tranco, puesto 812 |
| TRD-0813 | dominio | limpio | limpio | 0 | Tranco, puesto 813 |
| TRD-0814 | dominio | limpio | limpio | 0 | Tranco, puesto 814 |
| TRD-0815 | dominio | limpio | limpio | 0 | Tranco, puesto 815 |
| TRD-0816 | dominio | limpio | limpio | 0 | Tranco, puesto 816 |
| TRD-0817 | dominio | limpio | limpio | 0 | Tranco, puesto 817 |
| TRD-0818 | dominio | limpio | limpio | 0 | Tranco, puesto 818 |
| TRD-0819 | dominio | limpio | limpio | 0 | Tranco, puesto 819 |
| TRD-0820 | dominio | limpio | limpio | 0 | Tranco, puesto 820 |
| TRD-0821 | dominio | limpio | limpio | 0 | Tranco, puesto 821 |
| TRD-0822 | dominio | limpio | limpio | 0 | Tranco, puesto 822 |
| TRD-0823 | dominio | limpio | limpio | 0 | Tranco, puesto 823 |
| TRD-0824 | dominio | limpio | limpio | 0 | Tranco, puesto 824 |
| TRD-0825 | dominio | limpio | limpio | 0 | Tranco, puesto 825 |
| TRD-0826 | dominio | limpio | limpio | 0 | Tranco, puesto 826 |
| TRD-0827 | dominio | limpio | limpio | 0 | Tranco, puesto 827 |
| TRD-0828 | dominio | limpio | limpio | 0 | Tranco, puesto 828 |
| TRD-0829 | dominio | limpio | limpio | 0 | Tranco, puesto 829 |
| TRD-0830 | dominio | limpio | limpio | 0 | Tranco, puesto 830 |
| TRD-0831 | dominio | limpio | limpio | 0 | Tranco, puesto 831 |
| TRD-0832 | dominio | limpio | limpio | 0 | Tranco, puesto 832 |
| TRD-0833 | dominio | limpio | limpio | 0 | Tranco, puesto 833 |
| TRD-0834 | dominio | limpio | limpio | 0 | Tranco, puesto 834 |
| TRD-0835 | dominio | limpio | limpio | 0 | Tranco, puesto 835 |
| TRD-0836 | dominio | limpio | limpio | 0 | Tranco, puesto 836 |
| TRD-0837 | dominio | limpio | limpio | 0 | Tranco, puesto 837 |
| TRD-0838 | dominio | limpio | limpio | 0 | Tranco, puesto 838 |
| TRD-0839 | dominio | limpio | limpio | 0 | Tranco, puesto 839 |
| TRD-0840 | dominio | limpio | limpio | 0 | Tranco, puesto 840 |
| TRD-0841 | dominio | limpio | limpio | 0 | Tranco, puesto 841 |
| TRD-0842 | dominio | limpio | limpio | 0 | Tranco, puesto 842 |
| TRD-0843 | dominio | limpio | limpio | 0 | Tranco, puesto 843 |
| TRD-0844 | dominio | limpio | limpio | 0 | Tranco, puesto 844 |
| TRD-0845 | dominio | limpio | limpio | 0 | Tranco, puesto 845 |
| TRD-0846 | dominio | limpio | limpio | 0 | Tranco, puesto 846 |
| TRD-0847 | dominio | limpio | limpio | 0 | Tranco, puesto 847 |
| TRD-0848 | dominio | limpio | limpio | 0 | Tranco, puesto 848 |
| TRD-0849 | dominio | limpio | limpio | 0 | Tranco, puesto 849 |
| TRD-0850 | dominio | limpio | limpio | 0 | Tranco, puesto 850 |
| TRD-0851 | dominio | limpio | limpio | 0 | Tranco, puesto 851 |
| TRD-0852 | dominio | limpio | limpio | 0 | Tranco, puesto 852 |
| TRD-0853 | dominio | limpio | limpio | 0 | Tranco, puesto 853 |
| TRD-0854 | dominio | limpio | limpio | 0 | Tranco, puesto 854 |
| TRD-0855 | dominio | limpio | limpio | 0 | Tranco, puesto 855 |
| TRD-0856 | dominio | limpio | limpio | 0 | Tranco, puesto 856 |
| TRD-0857 | dominio | limpio | limpio | 0 | Tranco, puesto 857 |
| TRD-0858 | dominio | limpio | limpio | 0 | Tranco, puesto 858 |
| TRD-0859 | dominio | limpio | limpio | 0 | Tranco, puesto 859 |
| TRD-0860 | dominio | limpio | limpio | 0 | Tranco, puesto 860 |
| TRD-0861 | dominio | limpio | alerta | 30 | Tranco, puesto 861 |
| TRD-0862 | dominio | limpio | limpio | 0 | Tranco, puesto 862 |
| TRD-0863 | dominio | limpio | limpio | 0 | Tranco, puesto 863 |
| TRD-0864 | dominio | limpio | limpio | 0 | Tranco, puesto 864 |
| TRD-0865 | dominio | limpio | limpio | 0 | Tranco, puesto 865 |
| TRD-0866 | dominio | limpio | limpio | 0 | Tranco, puesto 866 |
| TRD-0867 | dominio | limpio | limpio | 0 | Tranco, puesto 867 |
| TRD-0868 | dominio | limpio | limpio | 0 | Tranco, puesto 868 |
| TRD-0869 | dominio | limpio | limpio | 0 | Tranco, puesto 869 |
| TRD-0870 | dominio | limpio | limpio | 0 | Tranco, puesto 870 |
| TRD-0871 | dominio | limpio | limpio | 0 | Tranco, puesto 871 |
| TRD-0872 | dominio | limpio | limpio | 0 | Tranco, puesto 872 |
| TRD-0873 | dominio | limpio | limpio | 0 | Tranco, puesto 873 |
| TRD-0874 | dominio | limpio | limpio | 0 | Tranco, puesto 874 |
| TRD-0875 | dominio | limpio | limpio | 0 | Tranco, puesto 875 |
| TRD-0876 | dominio | limpio | limpio | 0 | Tranco, puesto 876 |
| TRD-0877 | dominio | limpio | limpio | 0 | Tranco, puesto 877 |
| TRD-0878 | dominio | limpio | limpio | 0 | Tranco, puesto 878 |
| TRD-0879 | dominio | limpio | limpio | 0 | Tranco, puesto 879 |
| TRD-0880 | dominio | limpio | limpio | 0 | Tranco, puesto 880 |
| TRD-0881 | dominio | limpio | limpio | 0 | Tranco, puesto 881 |
| TRD-0882 | dominio | limpio | limpio | 0 | Tranco, puesto 882 |
| TRD-0883 | dominio | limpio | limpio | 0 | Tranco, puesto 883 |
| TRD-0884 | dominio | limpio | limpio | 0 | Tranco, puesto 884 |
| TRD-0885 | dominio | limpio | limpio | 0 | Tranco, puesto 885 |
| TRD-0886 | dominio | limpio | limpio | 0 | Tranco, puesto 886 |
| TRD-0887 | dominio | limpio | limpio | 0 | Tranco, puesto 887 |
| TRD-0888 | dominio | limpio | limpio | 0 | Tranco, puesto 888 |
| TRD-0889 | dominio | limpio | alerta | 30 | Tranco, puesto 889 |
| TRD-0890 | dominio | limpio | limpio | 0 | Tranco, puesto 890 |
| TRD-0891 | dominio | limpio | limpio | 0 | Tranco, puesto 891 |
| TRD-0892 | dominio | limpio | limpio | 0 | Tranco, puesto 892 |
| TRD-0893 | dominio | limpio | limpio | 0 | Tranco, puesto 893 |
| TRD-0894 | dominio | limpio | limpio | 0 | Tranco, puesto 894 |
| TRD-0895 | dominio | limpio | limpio | 0 | Tranco, puesto 895 |
| TRD-0896 | dominio | limpio | limpio | 0 | Tranco, puesto 896 |
| TRD-0897 | dominio | limpio | limpio | 0 | Tranco, puesto 897 |
| TRD-0898 | dominio | limpio | limpio | 0 | Tranco, puesto 898 |
| TRD-0899 | dominio | limpio | limpio | 0 | Tranco, puesto 899 |
| TRD-0900 | dominio | limpio | limpio | 0 | Tranco, puesto 900 |
| TRD-0901 | dominio | limpio | limpio | 0 | Tranco, puesto 901 |
| TRD-0902 | dominio | limpio | limpio | 0 | Tranco, puesto 902 |
| TRD-0903 | dominio | limpio | limpio | 0 | Tranco, puesto 903 |
| TRD-0904 | dominio | limpio | limpio | 0 | Tranco, puesto 904 |
| TRD-0905 | dominio | limpio | limpio | 0 | Tranco, puesto 905 |
| TRD-0906 | dominio | limpio | limpio | 0 | Tranco, puesto 906 |
| TRD-0907 | dominio | limpio | limpio | 0 | Tranco, puesto 907 |
| TRD-0908 | dominio | limpio | limpio | 0 | Tranco, puesto 908 |
| TRD-0909 | dominio | limpio | limpio | 0 | Tranco, puesto 909 |
| TRD-0910 | dominio | limpio | limpio | 0 | Tranco, puesto 910 |
| TRD-0911 | dominio | limpio | limpio | 0 | Tranco, puesto 911 |
| TRD-0912 | dominio | limpio | limpio | 0 | Tranco, puesto 912 |
| TRD-0913 | dominio | limpio | limpio | 0 | Tranco, puesto 913 |
| TRD-0914 | dominio | limpio | limpio | 0 | Tranco, puesto 914 |
| TRD-0915 | dominio | limpio | limpio | 0 | Tranco, puesto 915 |
| TRD-0916 | dominio | limpio | limpio | 0 | Tranco, puesto 916 |
| TRD-0917 | dominio | limpio | limpio | 0 | Tranco, puesto 917 |
| TRD-0918 | dominio | limpio | limpio | 0 | Tranco, puesto 918 |
| TRD-0919 | dominio | limpio | limpio | 0 | Tranco, puesto 919 |
| TRD-0920 | dominio | limpio | limpio | 0 | Tranco, puesto 920 |
| TRD-0921 | dominio | limpio | limpio | 0 | Tranco, puesto 921 |
| TRD-0922 | dominio | limpio | limpio | 0 | Tranco, puesto 922 |
| TRD-0923 | dominio | limpio | limpio | 0 | Tranco, puesto 923 |
| TRD-0924 | dominio | limpio | limpio | 0 | Tranco, puesto 924 |
| TRD-0925 | dominio | limpio | limpio | 0 | Tranco, puesto 925 |
| TRD-0926 | dominio | limpio | limpio | 0 | Tranco, puesto 926 |
| TRD-0927 | dominio | limpio | limpio | 0 | Tranco, puesto 927 |
| TRD-0928 | dominio | limpio | limpio | 0 | Tranco, puesto 928 |
| TRD-0929 | dominio | limpio | limpio | 0 | Tranco, puesto 929 |
| TRD-0930 | dominio | limpio | limpio | 0 | Tranco, puesto 930 |
| TRD-0931 | dominio | limpio | limpio | 0 | Tranco, puesto 931 |
| TRD-0932 | dominio | limpio | limpio | 0 | Tranco, puesto 932 |
| TRD-0933 | dominio | limpio | limpio | 0 | Tranco, puesto 933 |
| TRD-0934 | dominio | limpio | limpio | 0 | Tranco, puesto 934 |
| TRD-0935 | dominio | limpio | limpio | 0 | Tranco, puesto 935 |
| TRD-0936 | dominio | limpio | limpio | 0 | Tranco, puesto 936 |
| TRD-0937 | dominio | limpio | limpio | 0 | Tranco, puesto 937 |
| TRD-0938 | dominio | limpio | limpio | 0 | Tranco, puesto 938 |
| TRD-0939 | dominio | limpio | limpio | 0 | Tranco, puesto 939 |
| TRD-0940 | dominio | limpio | limpio | 0 | Tranco, puesto 940 |
| TRD-0941 | dominio | limpio | limpio | 0 | Tranco, puesto 941 |
| TRD-0942 | dominio | limpio | limpio | 0 | Tranco, puesto 942 |
| TRD-0943 | dominio | limpio | limpio | 0 | Tranco, puesto 943 |
| TRD-0944 | dominio | limpio | limpio | 0 | Tranco, puesto 944 |
| TRD-0945 | dominio | limpio | limpio | 0 | Tranco, puesto 945 |
| TRD-0946 | dominio | limpio | limpio | 0 | Tranco, puesto 946 |
| TRD-0947 | dominio | limpio | limpio | 0 | Tranco, puesto 947 |
| TRD-0948 | dominio | limpio | limpio | 0 | Tranco, puesto 948 |
| TRD-0949 | dominio | limpio | limpio | 0 | Tranco, puesto 949 |
| TRD-0950 | dominio | limpio | limpio | 0 | Tranco, puesto 950 |
| TRD-0951 | dominio | limpio | limpio | 0 | Tranco, puesto 951 |
| TRD-0952 | dominio | limpio | limpio | 0 | Tranco, puesto 952 |
| TRD-0953 | dominio | limpio | limpio | 0 | Tranco, puesto 953 |
| TRD-0954 | dominio | limpio | limpio | 0 | Tranco, puesto 954 |
| TRD-0955 | dominio | limpio | limpio | 0 | Tranco, puesto 955 |
| TRD-0956 | dominio | limpio | limpio | 0 | Tranco, puesto 956 |
| TRD-0957 | dominio | limpio | limpio | 0 | Tranco, puesto 957 |
| TRD-0958 | dominio | limpio | limpio | 8 | Tranco, puesto 958 |
| TRD-0959 | dominio | limpio | limpio | 0 | Tranco, puesto 959 |
| TRD-0960 | dominio | limpio | limpio | 0 | Tranco, puesto 960 |
| TRD-0961 | dominio | limpio | limpio | 0 | Tranco, puesto 961 |
| TRD-0962 | dominio | limpio | limpio | 0 | Tranco, puesto 962 |
| TRD-0963 | dominio | limpio | limpio | 0 | Tranco, puesto 963 |
| TRD-0964 | dominio | limpio | limpio | 0 | Tranco, puesto 964 |
| TRD-0965 | dominio | limpio | limpio | 0 | Tranco, puesto 965 |
| TRD-0966 | dominio | limpio | limpio | 0 | Tranco, puesto 966 |
| TRD-0967 | dominio | limpio | limpio | 0 | Tranco, puesto 967 |
| TRD-0968 | dominio | limpio | limpio | 0 | Tranco, puesto 968 |
| TRD-0969 | dominio | limpio | limpio | 0 | Tranco, puesto 969 |
| TRD-0970 | dominio | limpio | limpio | 0 | Tranco, puesto 970 |
| TRD-0971 | dominio | limpio | limpio | 0 | Tranco, puesto 971 |
| TRD-0972 | dominio | limpio | limpio | 0 | Tranco, puesto 972 |
| TRD-0973 | dominio | limpio | limpio | 0 | Tranco, puesto 973 |
| TRD-0974 | dominio | limpio | limpio | 0 | Tranco, puesto 974 |
| TRD-0975 | dominio | limpio | limpio | 0 | Tranco, puesto 975 |
| TRD-0976 | dominio | limpio | limpio | 0 | Tranco, puesto 976 |
| TRD-0977 | dominio | limpio | limpio | 0 | Tranco, puesto 977 |
| TRD-0978 | dominio | limpio | limpio | 0 | Tranco, puesto 978 |
| TRD-0979 | dominio | limpio | limpio | 0 | Tranco, puesto 979 |
| TRD-0980 | dominio | limpio | limpio | 0 | Tranco, puesto 980 |
| TRD-0981 | dominio | limpio | limpio | 0 | Tranco, puesto 981 |
| TRD-0982 | dominio | limpio | limpio | 0 | Tranco, puesto 982 |
| TRD-0983 | dominio | limpio | limpio | 0 | Tranco, puesto 983 |
| TRD-0984 | dominio | limpio | limpio | 0 | Tranco, puesto 984 |
| TRD-0985 | dominio | limpio | limpio | 0 | Tranco, puesto 985 |
| TRD-0986 | dominio | limpio | limpio | 0 | Tranco, puesto 986 |
| TRD-0987 | dominio | limpio | limpio | 0 | Tranco, puesto 987 |
| TRD-0988 | dominio | limpio | limpio | 0 | Tranco, puesto 988 |
| TRD-0989 | dominio | limpio | limpio | 0 | Tranco, puesto 989 |
| TRD-0990 | dominio | limpio | limpio | 0 | Tranco, puesto 990 |
| TRD-0991 | dominio | limpio | limpio | 0 | Tranco, puesto 991 |
| TRD-0992 | dominio | limpio | alerta | 30 | Tranco, puesto 992 |
| TRD-0993 | dominio | limpio | limpio | 0 | Tranco, puesto 993 |
| TRD-0994 | dominio | limpio | limpio | 0 | Tranco, puesto 994 |
| TRD-0995 | dominio | limpio | limpio | 0 | Tranco, puesto 995 |
| TRD-0996 | dominio | limpio | limpio | 0 | Tranco, puesto 996 |
| TRD-0997 | dominio | limpio | limpio | 0 | Tranco, puesto 997 |
| TRD-0998 | dominio | limpio | limpio | 0 | Tranco, puesto 998 |
| TRD-0999 | dominio | limpio | limpio | 0 | Tranco, puesto 999 |
| TRD-1000 | dominio | limpio | limpio | 0 | Tranco, puesto 1000 |
| IPB-01 | dominio | limpio | alerta | 20 | Google Public DNS |
| IPB-02 | dominio | limpio | alerta | 20 | Cloudflare DNS |
| IPB-03 | dominio | limpio | alerta | 20 | Quad9 DNS |
| IPB-04 | dominio | limpio | alerta | 20 | OpenDNS |
| MISP-0001 | url | alerta | limpio | 15 | MISP CIRCL, evento 931832a0-f7dc-4088-b0d0-9808ad05d585, tlp:clear, atributo url |
| MISP-0002 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e050e6-ac24-43d3-9c24-4f71950d210f, tlp:white, atributo url |
| MISP-0003 | url | alerta | limpio | 10 | MISP CIRCL, evento 57874883-feb8-4538-9f4c-472c950d210f, tlp:white, atributo url |
| MISP-0004 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ba873e-5c9c-4b00-9c3b-422d950d210f, tlp:white, atributo url |
| MISP-0005 | url | alerta | limpio | 10 | MISP CIRCL, evento f45fe125-7f3f-4335-bf74-5ab61eb5b645, tlp:clear, atributo url |
| MISP-0006 | url | alerta | alerta | 35 | MISP CIRCL, evento b0135754-b115-47c4-811c-e6840fe03f50, tlp:clear, atributo url |
| MISP-0007 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c4240d-f048-4702-9aed-800e950d210f, tlp:white, atributo url |
| MISP-0008 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c4c9a6-f808-4e56-b64a-4713950d210f, tlp:white, atributo url |
| MISP-0009 | url | alerta | limpio | 0 | MISP CIRCL, evento 931832a0-f7dc-4088-b0d0-9808ad05d585, tlp:clear, atributo url |
| MISP-0010 | url | alerta | limpio | 10 | MISP CIRCL, evento 57cec781-097c-4ed2-9dd0-7014950d210f, tlp:white, atributo url |
| MISP-0011 | url | alerta | limpio | 0 | MISP CIRCL, evento ff477867-67c8-4210-99c9-52cf737b9811, tlp:white, atributo url |
| MISP-0012 | url | alerta | limpio | 10 | MISP CIRCL, evento 5720accd-dd28-45f8-80e5-4605950d210f, tlp:white, atributo url |
| MISP-0013 | url | alerta | limpio | 0 | MISP CIRCL, evento ff477867-67c8-4210-99c9-52cf737b9811, tlp:white, atributo url |
| MISP-0014 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d94b0f-ffd4-4363-945d-45f0950d210f, tlp:white, atributo url |
| MISP-0015 | url | alerta | limpio | 10 | MISP CIRCL, evento 58355b51-ce70-4549-84cf-6ba7950d210f, tlp:white, atributo url |
| MISP-0016 | url | alerta | limpio | 10 | MISP CIRCL, evento 582448cc-8644-4ca1-81df-4b86950d210f, tlp:white, atributo uri |
| MISP-0017 | url | alerta | limpio | 10 | MISP CIRCL, evento 576a3d71-3fec-423a-86cd-3470950d210f, tlp:white, atributo url |
| MISP-0018 | url | alerta | limpio | 10 | MISP CIRCL, evento 57cec781-097c-4ed2-9dd0-7014950d210f, tlp:white, atributo url |
| MISP-0019 | url | alerta | alerta | 35 | MISP CIRCL, evento 2e7a515f-c380-4915-a505-9568ccc00d22, tlp:white, atributo url |
| MISP-0020 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a044f70-28a8-45a4-b350-cdab950d210f, tlp:white, atributo url |
| MISP-0021 | url | alerta | limpio | 10 | MISP CIRCL, evento 59cd3b91-95a4-4efd-9334-4c5b950d210f, tlp:white, atributo url |
| MISP-0022 | url | alerta | limpio | 10 | MISP CIRCL, evento 584f1ea5-0d94-4052-9071-465502de0b81, tlp:white, atributo url |
| MISP-0023 | url | alerta | alerta | 35 | MISP CIRCL, evento 5720accd-dd28-45f8-80e5-4605950d210f, tlp:white, atributo url |
| MISP-0024 | url | alerta | limpio | 10 | MISP CIRCL, evento 582448cc-8644-4ca1-81df-4b86950d210f, tlp:white, atributo uri |
| MISP-0025 | url | alerta | limpio | 0 | MISP CIRCL, evento 56e029d7-6afc-4654-a6a7-40bb950d210f, tlp:white, atributo url |
| MISP-0026 | url | alerta | limpio | 10 | MISP CIRCL, evento 584f1ea5-0d94-4052-9071-465502de0b81, tlp:white, atributo url |
| MISP-0027 | url | alerta | alerta | 39 | MISP CIRCL, evento 58c302f0-3068-4b0a-91c2-463f02de0b81, tlp:white, atributo url |
| MISP-0028 | url | alerta | limpio | 10 | MISP CIRCL, evento 59cd3b91-95a4-4efd-9334-4c5b950d210f, tlp:white, atributo url |
| MISP-0029 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c28fd3-6c10-44dd-b40d-46f5950d210f, tlp:white, atributo url |
| MISP-0030 | url | alerta | alerta | 60 | MISP CIRCL, evento 5b6d858f-6cb0-4a06-b826-57f5950d210f, tlp:white, atributo url |
| MISP-0031 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e6c7d5-4240-4640-a214-4bef950d210f, tlp:white, atributo url |
| MISP-0032 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c6ac4c-c60c-4f79-a38f-b666950d210f, tlp:white, atributo url |
| MISP-0033 | url | alerta | limpio | 10 | MISP CIRCL, evento 57f64039-dec0-4c41-b2eb-42e7950d210f, tlp:white, atributo url |
| MISP-0034 | url | alerta | limpio | 10 | MISP CIRCL, evento 5d3145a8-b2c4-49d7-9b5c-4f4368f8e8cf, tlp:white, atributo url |
| MISP-0035 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b0598ec-97ac-4456-9246-dcdb0acd0835, tlp:white, atributo url |
| MISP-0036 | url | alerta | limpio | 10 | MISP CIRCL, evento 59b657a9-22b4-4223-a908-fc5a950d210f, tlp:white, atributo url |
| MISP-0037 | url | alerta | limpio | 10 | MISP CIRCL, evento 585251ea-ab8c-40bc-86e0-436b950d210f, tlp:white, atributo url |
| MISP-0038 | url | alerta | limpio | 10 | MISP CIRCL, evento 594a5e89-05fc-40b3-bf5a-4c9b950d210f, tlp:white, atributo url |
| MISP-0039 | url | alerta | limpio | 10 | MISP CIRCL, evento 59b7cd9e-57e4-42c6-b1ce-440d950d210f, tlp:white, atributo url |
| MISP-0040 | url | alerta | limpio | 10 | MISP CIRCL, evento 593133d6-46f4-49e7-b1f6-422f950d210f, tlp:white, atributo url |
| MISP-0041 | url | alerta | limpio | 10 | MISP CIRCL, evento e7ba6328-3c18-4578-a7c2-96a151170246, tlp:white, atributo url |
| MISP-0042 | url | alerta | alerta | 35 | MISP CIRCL, evento 5adf7b6e-eb68-43dc-8a49-47b1950d210f, tlp:white, atributo url |
| MISP-0043 | url | alerta | limpio | 10 | MISP CIRCL, evento 59de12ce-625c-4b9a-95fb-fc5b950d210f, tlp:white, atributo url |
| MISP-0044 | url | alerta | limpio | 10 | MISP CIRCL, evento 59a4fb50-e07c-48d8-b0c8-483c950d210f, tlp:white, atributo url |
| MISP-0045 | url | alerta | alerta | 25 | MISP CIRCL, evento 5dfce305-c520-4a71-9094-47c702de0b81, tlp:white, atributo url |
| MISP-0046 | url | alerta | limpio | 10 | MISP CIRCL, evento 576d3a39-fe90-4921-85cc-4e3c950d210f, tlp:white, atributo url |
| MISP-0047 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a04510c-b2d0-467b-97a3-75a9950d210f, tlp:white, atributo url |
| MISP-0048 | url | alerta | limpio | 0 | MISP CIRCL, evento 5b6aad49-a01c-4070-aba8-4b32950d210f, tlp:white, atributo url |
| MISP-0049 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b337664-88a4-4764-a97f-205b0acd0835, tlp:white, atributo url |
| MISP-0050 | url | alerta | limpio | 10 | MISP CIRCL, evento b0135754-b115-47c4-811c-e6840fe03f50, tlp:clear, atributo url |
| MISP-0051 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c98935-5fdc-4632-8d61-4af1950d210f, tlp:white, atributo url |
| MISP-0052 | url | alerta | limpio | 10 | MISP CIRCL, evento 57721299-5610-4220-97b0-4329950d210f, tlp:white, atributo url |
| MISP-0053 | url | alerta | limpio | 10 | MISP CIRCL, evento 578e2285-12cc-4a15-b078-4b74950d210f, tlp:white, atributo url |
| MISP-0054 | url | alerta | alerta | 60 | MISP CIRCL, evento 317bb250-bddd-4c57-82a3-5a068f5b8d7f, tlp:clear, atributo url |
| MISP-0055 | url | alerta | limpio | 0 | MISP CIRCL, evento 58b59c8c-faa8-4919-97cf-4af602de0b81, tlp:white, atributo url |
| MISP-0056 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d8f433-4934-4b7e-a2e3-43ea950d210f, tlp:white, atributo url |
| MISP-0057 | url | alerta | limpio | 0 | MISP CIRCL, evento 5b597959-6310-43e8-80b2-4d30950d210f, tlp:white, atributo url |
| MISP-0058 | url | alerta | alerta | 25 | MISP CIRCL, evento 5ba1d01f-27cc-438f-9cbc-4652950d210f, tlp:white, atributo url |
| MISP-0059 | url | alerta | limpio | 10 | MISP CIRCL, evento 56313b33-93f0-426f-99ea-26bc950d210b, tlp:white, atributo url |
| MISP-0060 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d3797c-e740-4fba-9d1b-4164950d210f, tlp:white, atributo url |
| MISP-0061 | url | alerta | limpio | 10 | MISP CIRCL, evento 57b5adc4-9f48-4cb4-9a0b-4471950d210f, tlp:white, atributo url |
| MISP-0062 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a044f70-28a8-45a4-b350-cdab950d210f, tlp:white, atributo url |
| MISP-0063 | url | alerta | limpio | 10 | MISP CIRCL, evento 593a4041-f17c-4fdc-bc58-46b3950d210f, tlp:white, atributo url |
| MISP-0064 | url | alerta | limpio | 10 | MISP CIRCL, evento 59496390-0cf4-4bf9-a93a-e1c402de0b81, tlp:white, atributo url |
| MISP-0065 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ea66db-7dd0-4c43-823f-4d2a950d210f, tlp:white, atributo url |
| MISP-0066 | url | alerta | alerta | 35 | MISP CIRCL, evento 59b2b505-0c68-4319-8278-7f0b950d210f, tlp:white, atributo url |
| MISP-0067 | url | alerta | limpio | 10 | MISP CIRCL, evento 57cd8beb-79e4-4497-931f-4249950d210f, tlp:white, atributo url |
| MISP-0068 | url | alerta | limpio | 10 | MISP CIRCL, evento 5e27f3d8-e238-4290-8b2c-422e950d210f, tlp:white, atributo url |
| MISP-0069 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b06a4b4-6e74-40b8-ae95-9fc10acd0835, tlp:white, atributo url |
| MISP-0070 | url | alerta | limpio | 10 | MISP CIRCL, evento 57f74bd6-915c-43db-8a24-4d93950d210f, tlp:white, atributo url |
| MISP-0071 | url | alerta | alerta | 25 | MISP CIRCL, evento 58c302f0-3068-4b0a-91c2-463f02de0b81, tlp:white, atributo url |
| MISP-0072 | url | alerta | limpio | 10 | MISP CIRCL, evento 593133d6-46f4-49e7-b1f6-422f950d210f, tlp:white, atributo url |
| MISP-0073 | url | alerta | alerta | 35 | MISP CIRCL, evento 592c3a88-9578-4f8a-8540-4fa5950d210f, tlp:white, atributo url |
| MISP-0074 | url | alerta | limpio | 10 | MISP CIRCL, evento 58e73aab-3530-44d8-94b7-4cbf950d210f, tlp:white, atributo url |
| MISP-0075 | url | alerta | limpio | 10 | MISP CIRCL, evento 591bfbca-a168-4ca0-b1d8-4c14950d210f, tlp:white, atributo url |
| MISP-0076 | url | alerta | limpio | 10 | MISP CIRCL, evento 57fdfd37-72a8-4308-a5e2-4b98950d210f, tlp:white, atributo url |
| MISP-0077 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ba873e-5c9c-4b00-9c3b-422d950d210f, tlp:white, atributo url |
| MISP-0078 | url | alerta | limpio | 0 | MISP CIRCL, evento 5bbe09c9-9040-4415-bd25-45b7950d210f, tlp:white, atributo url |
| MISP-0079 | url | alerta | limpio | 10 | MISP CIRCL, evento 57f64039-dec0-4c41-b2eb-42e7950d210f, tlp:white, atributo url |
| MISP-0080 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d91d75-0f30-4939-b8dd-48fd950d210f, tlp:white, atributo url |
| MISP-0081 | url | alerta | limpio | 10 | MISP CIRCL, evento f45fe125-7f3f-4335-bf74-5ab61eb5b645, tlp:clear, atributo url |
| MISP-0082 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b337664-88a4-4764-a97f-205b0acd0835, tlp:white, atributo url |
| MISP-0083 | url | alerta | limpio | 10 | MISP CIRCL, evento 58046227-00a0-47fb-a125-c025950d210f, tlp:white, atributo url |
| MISP-0084 | url | alerta | limpio | 10 | MISP CIRCL, evento 5af2a95d-762c-4692-9843-4ab3950d210f, tlp:white, atributo url |
| MISP-0085 | url | alerta | alerta | 35 | MISP CIRCL, evento 56fad784-e8ec-4dcf-9384-47bf02de0b81, tlp:white, atributo url |
| MISP-0086 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b06a89d-64d4-4643-a41e-c25d0acd0835, tlp:white, atributo url |
| MISP-0087 | url | alerta | limpio | 10 | MISP CIRCL, evento 57482a58-58b0-42f8-bf2b-46b0950d210f, tlp:white, atributo url |
| MISP-0088 | url | alerta | limpio | 10 | MISP CIRCL, evento 576a3d71-3fec-423a-86cd-3470950d210f, tlp:white, atributo url |
| MISP-0089 | url | alerta | limpio | 10 | MISP CIRCL, evento 58355b51-ce70-4549-84cf-6ba7950d210f, tlp:white, atributo url |
| MISP-0090 | url | alerta | alerta | 35 | MISP CIRCL, evento 5991e185-1808-4a0a-8df5-c44402de0b81, tlp:white, atributo url |
| MISP-0091 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c43d9b-61a4-43b7-985b-4558950d210f, tlp:white, atributo url |
| MISP-0092 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b0598ec-97ac-4456-9246-dcdb0acd0835, tlp:white, atributo url |
| MISP-0093 | url | alerta | limpio | 0 | MISP CIRCL, evento 591d952f-ff4c-4fae-92dd-4a9e950d210f, tlp:white, atributo url |
| MISP-0094 | url | alerta | limpio | 10 | MISP CIRCL, evento 5942404e-7c54-4842-8599-4037950d210f, tlp:white, atributo url |
| MISP-0095 | url | alerta | limpio | 10 | MISP CIRCL, evento 593a4041-f17c-4fdc-bc58-46b3950d210f, tlp:white, atributo url |
| MISP-0096 | url | alerta | limpio | 10 | MISP CIRCL, evento 5950fd6b-2b68-42c6-9855-47cc950d210f, tlp:white, atributo url |
| MISP-0097 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d8f433-4934-4b7e-a2e3-43ea950d210f, tlp:white, atributo url |
| MISP-0098 | url | alerta | alerta | 35 | MISP CIRCL, evento 5e70a28a-d97c-47f6-a229-40990a0a020f, tlp:white, atributo url |
| MISP-0099 | url | alerta | limpio | 10 | MISP CIRCL, evento 59259700-5778-40e2-9800-b458950d210f, tlp:white, atributo url |
| MISP-0100 | url | alerta | alerta | 35 | MISP CIRCL, evento 317bb250-bddd-4c57-82a3-5a068f5b8d7f, tlp:clear, atributo url |
| MISP-0101 | url | alerta | limpio | 10 | MISP CIRCL, evento 57b472bd-2dc0-4304-90a6-4ad4950d210f, tlp:white, atributo url |
| MISP-0102 | url | alerta | limpio | 10 | MISP CIRCL, evento 59b657a9-22b4-4223-a908-fc5a950d210f, tlp:white, atributo url |
| MISP-0103 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d4b6f8-75b0-4cc8-9872-43de950d210f, tlp:white, atributo url |
| MISP-0104 | url | alerta | alerta | 35 | MISP CIRCL, evento 56e050e6-ac24-43d3-9c24-4f71950d210f, tlp:white, atributo url |
| MISP-0105 | url | alerta | limpio | 10 | MISP CIRCL, evento 5922e0ac-0314-43d5-b36e-4ac4950d210f, tlp:white, atributo url |
| MISP-0106 | url | alerta | limpio | 10 | MISP CIRCL, evento 5ca71f6e-3ee8-4013-8a5f-4171950d210f, tlp:white, atributo url |
| MISP-0107 | url | alerta | limpio | 10 | MISP CIRCL, evento 57205b50-c19c-4411-ae0e-4414950d210f, tlp:white, atributo url |
| MISP-0108 | url | alerta | limpio | 10 | MISP CIRCL, evento be8c3307-4b09-4ddf-af24-41c2385d8036, tlp:white, atributo url |
| MISP-0109 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b06a4b4-6e74-40b8-ae95-9fc10acd0835, tlp:white, atributo url |
| MISP-0110 | url | alerta | limpio | 10 | MISP CIRCL, evento 57db9e5a-8178-469b-8e29-4e5d950d210f, tlp:white, atributo url |
| MISP-0111 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c06b68-3140-4c25-9335-4724950d210f, tlp:white, atributo url |
| MISP-0112 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ee144e-ad24-4175-ba0e-4943950d210f, tlp:white, atributo url |
| MISP-0113 | url | alerta | alerta | 25 | MISP CIRCL, evento 59b2b3c1-f0e0-4c07-9577-7f0b950d210f, tlp:white, atributo url |
| MISP-0114 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c6aa95-f274-4fcf-8007-b664950d210f, tlp:white, atributo url |
| MISP-0115 | url | alerta | limpio | 10 | MISP CIRCL, evento 59cdf517-df58-40ed-bb9f-47bb950d210f, tlp:white, atributo url |
| MISP-0116 | url | alerta | limpio | 10 | MISP CIRCL, evento 59b6a0c8-ed80-4d1a-8693-4551950d210f, tlp:white, atributo url |
| MISP-0117 | url | alerta | alerta | 22 | MISP CIRCL, evento 57b4b374-aa14-40c1-9518-4dde02de0b81, tlp:white, atributo url |
| MISP-0118 | url | alerta | limpio | 10 | MISP CIRCL, evento 57cebd3b-3b9c-4f70-95ff-414d950d210f, tlp:white, atributo url |
| MISP-0119 | url | alerta | limpio | 10 | MISP CIRCL, evento 57821cf6-9750-4857-9803-29fd02de0b81, tlp:white, atributo url |
| MISP-0120 | url | alerta | limpio | 10 | MISP CIRCL, evento 57bc3c97-4468-4077-b757-8d97950d210f, tlp:white, atributo url |
| MISP-0121 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d283a1-9528-4be3-9553-46e5950d210f, tlp:white, atributo url |
| MISP-0122 | url | alerta | limpio | 10 | MISP CIRCL, evento 5af5a46d-52e8-4740-997c-56790acd0835, tlp:white, atributo url |
| MISP-0123 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b61a496-b034-4321-9406-e0330acd0835, tlp:white, atributo url |
| MISP-0124 | url | alerta | limpio | 10 | MISP CIRCL, evento 57205b50-c19c-4411-ae0e-4414950d210f, tlp:white, atributo url |
| MISP-0125 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d6c85d-01c8-41ba-8ec2-40e7950d210f, tlp:white, atributo url |
| MISP-0126 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c38eb9d-a470-4466-8aa5-461802de0b81, tlp:white, atributo url |
| MISP-0127 | url | alerta | limpio | 10 | MISP CIRCL, evento 57cebd3b-3b9c-4f70-95ff-414d950d210f, tlp:white, atributo url |
| MISP-0128 | url | alerta | limpio | 0 | MISP CIRCL, evento 5bbe09c9-9040-4415-bd25-45b7950d210f, tlp:white, atributo url |
| MISP-0129 | url | alerta | limpio | 10 | MISP CIRCL, evento 57821cf6-9750-4857-9803-29fd02de0b81, tlp:white, atributo url |
| MISP-0130 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ce3d45-fc70-4852-bf6d-46e4950d210f, tlp:white, atributo url |
| MISP-0131 | url | alerta | limpio | 10 | MISP CIRCL, evento 59259700-5778-40e2-9800-b458950d210f, tlp:white, atributo url |
| MISP-0132 | url | alerta | limpio | 10 | MISP CIRCL, evento 5703b3c1-e6a4-421a-a394-440f950d210f, tlp:white, atributo url |
| MISP-0133 | url | alerta | alerta | 25 | MISP CIRCL, evento 5deea6f2-568c-4fe3-a457-0d230a0a019b, tlp:white, atributo url |
| MISP-0134 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d2cf18-fa64-4a18-978e-4b6e950d210f, tlp:white, atributo url |
| MISP-0135 | url | alerta | limpio | 10 | MISP CIRCL, evento 57480ad9-8584-45c5-9a20-45d5950d210f, tlp:white, atributo url |
| MISP-0136 | url | alerta | alerta | 25 | MISP CIRCL, evento 91a106b2-5ae3-4433-a885-fe3023adb768, tlp:white, atributo url |
| MISP-0137 | url | alerta | limpio | 10 | MISP CIRCL, evento 59b2b3c1-f0e0-4c07-9577-7f0b950d210f, tlp:white, atributo url |
| MISP-0138 | url | alerta | limpio | 10 | MISP CIRCL, evento 59b7cd9e-57e4-42c6-b1ce-440d950d210f, tlp:white, atributo url |
| MISP-0139 | url | alerta | alerta | 25 | MISP CIRCL, evento 561d86b1-3fdc-4229-84dd-1048950d210b, tlp:white, atributo url |
| MISP-0140 | url | alerta | limpio | 10 | MISP CIRCL, evento 56c44d9a-a738-4a22-9306-058c950d210f, tlp:white, atributo url |
| MISP-0141 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a0f0f64-4be0-4b9f-b6e3-5e08950d210f, tlp:white, atributo url |
| MISP-0142 | url | alerta | limpio | 10 | MISP CIRCL, evento 577265af-55ac-4489-98e9-041d950d210f, tlp:white, atributo url |
| MISP-0143 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b0438ad-6d20-4a53-9a8b-2c1c0acd0835, tlp:white, atributo url |
| MISP-0144 | url | alerta | alerta | 35 | MISP CIRCL, evento 5902dd26-4a34-4d46-be1f-45f8950d210f, tlp:white, atributo url |
| MISP-0145 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a26b911-af14-4c92-86a9-446c950d210f, tlp:white, atributo url |
| MISP-0146 | url | alerta | alerta | 35 | MISP CIRCL, evento 5526b0e5-e2a4-45cd-abee-a5f5950d210b, tlp:white, atributo url |
| MISP-0147 | url | alerta | limpio | 10 | MISP CIRCL, evento 5790e667-46bc-453e-bb78-44d0950d210f, tlp:white, atributo url |
| MISP-0148 | url | alerta | alerta | 35 | MISP CIRCL, evento 58c6915b-50e8-431f-a9ed-420b950d210f, tlp:white, atributo url |
| MISP-0149 | url | alerta | limpio | 10 | MISP CIRCL, evento 57b472bd-2dc0-4304-90a6-4ad4950d210f, tlp:white, atributo url |
| MISP-0150 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a3b6be0-1924-4671-8829-d895950d210f, tlp:white, atributo url |
| MISP-0151 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e92123-fd6c-44cc-a842-42c0950d210f, tlp:white, atributo url |
| MISP-0152 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c4c9a6-f808-4e56-b64a-4713950d210f, tlp:white, atributo url |
| MISP-0153 | url | alerta | limpio | 14 | MISP CIRCL, evento 59b7f2a6-e0bc-431c-af2f-4b18950d210f, tlp:white, atributo url |
| MISP-0154 | url | alerta | limpio | 10 | MISP CIRCL, evento 596f5959-4fd4-4d5c-9878-46e3950d210f, tlp:white, atributo url |
| MISP-0155 | url | alerta | limpio | 10 | MISP CIRCL, evento 59318aac-4e04-4616-9682-43ff950d210f, tlp:white, atributo url |
| MISP-0156 | url | alerta | alerta | 35 | MISP CIRCL, evento 56e2a7d9-097c-4fae-9f76-4cac950d210f, tlp:white, atributo url |
| MISP-0157 | url | alerta | limpio | 10 | MISP CIRCL, evento 577265af-55ac-4489-98e9-041d950d210f, tlp:white, atributo url |
| MISP-0158 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ef2c5a-eed8-4b10-88c4-4685950d210f, tlp:white, atributo url |
| MISP-0159 | url | alerta | alerta | 35 | MISP CIRCL, evento 5720bf21-9d4c-40b2-9088-45e6950d210f, tlp:white, atributo url |
| MISP-0160 | url | alerta | limpio | 10 | MISP CIRCL, evento 578cca12-1490-4cee-85de-4c29950d210f, tlp:white, atributo url |
| MISP-0161 | url | alerta | alerta | 25 | MISP CIRCL, evento 5cf0f134-f504-42dd-b11e-9071950d210f, tlp:white, atributo url |
| MISP-0162 | url | alerta | limpio | 10 | MISP CIRCL, evento 57bc3c97-4468-4077-b757-8d97950d210f, tlp:white, atributo url |
| MISP-0163 | url | alerta | limpio | 10 | MISP CIRCL, evento 57480ad9-8584-45c5-9a20-45d5950d210f, tlp:white, atributo url |
| MISP-0164 | url | alerta | limpio | 10 | MISP CIRCL, evento 576d3a39-fe90-4921-85cc-4e3c950d210f, tlp:white, atributo url |
| MISP-0165 | url | alerta | limpio | 10 | MISP CIRCL, evento 59df77e7-2420-4c6c-bc2c-44ce950d210f, tlp:white, atributo url |
| MISP-0166 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b194472-fbac-4d90-8504-c0f80acd0835, tlp:white, atributo url |
| MISP-0167 | url | alerta | limpio | 10 | MISP CIRCL, evento 5745b0f7-3af4-4b0f-aa89-456f950d210f, tlp:white, atributo url |
| MISP-0168 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a0f0f64-4be0-4b9f-b6e3-5e08950d210f, tlp:white, atributo url |
| MISP-0169 | url | alerta | limpio | 10 | MISP CIRCL, evento 34493f6d-9441-45df-9cb4-4de473709081, tlp:white, atributo url |
| MISP-0170 | url | alerta | limpio | 10 | MISP CIRCL, evento 57469dce-e55c-4edc-8e0b-43a6950d210f, tlp:white, atributo url |
| MISP-0171 | url | alerta | limpio | 10 | MISP CIRCL, evento 59b6a0c8-ed80-4d1a-8693-4551950d210f, tlp:white, atributo url |
| MISP-0172 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d21cf5-3d14-46f2-9845-4f7d950d210f, tlp:white, atributo url |
| MISP-0173 | url | alerta | limpio | 10 | MISP CIRCL, evento 57db9b97-4ad8-41d7-8c98-4cbb950d210f, tlp:white, atributo url |
| MISP-0174 | url | alerta | limpio | 10 | MISP CIRCL, evento 5af5a58a-66f4-4eaf-b946-59320acd0835, tlp:white, atributo url |
| MISP-0175 | url | alerta | limpio | 10 | MISP CIRCL, evento 57b5b7eb-208c-4c32-ae59-4ec2950d210f, tlp:white, atributo url |
| MISP-0176 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b191ead-fac0-4f21-aaef-b9700acd0835, tlp:white, atributo url |
| MISP-0177 | url | alerta | limpio | 10 | MISP CIRCL, evento 59281443-312c-4b77-aef7-447d950d210f, tlp:white, atributo url |
| MISP-0178 | url | alerta | limpio | 10 | MISP CIRCL, evento 5774c987-1c30-4e78-a85d-c821950d210f, tlp:white, atributo url |
| MISP-0179 | url | alerta | alerta | 35 | MISP CIRCL, evento 5c6d21e5-bb60-47b7-b892-42e6950d2111, tlp:white, atributo url |
| MISP-0180 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a044f31-7dec-4bf7-b031-cc6f950d210f, tlp:white, atributo url |
| MISP-0181 | url | alerta | limpio | 10 | MISP CIRCL, evento 59e8c165-4460-4066-baa8-35d6950d210f, tlp:white, atributo url |
| MISP-0182 | url | alerta | limpio | 10 | MISP CIRCL, evento 599bfa79-e7e0-44a9-a0fb-5bfb950d210f, tlp:white, atributo url |
| MISP-0183 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a26b77f-6250-4b25-bd53-4496950d210f, tlp:white, atributo url |
| MISP-0184 | url | alerta | limpio | 10 | MISP CIRCL, evento 59b2b505-0c68-4319-8278-7f0b950d210f, tlp:white, atributo url |
| MISP-0185 | url | alerta | limpio | 10 | MISP CIRCL, evento 560ad646-3e08-4331-87b2-cfb8950d210b, tlp:white, atributo url |
| MISP-0186 | url | alerta | limpio | 10 | MISP CIRCL, evento 578601ff-dbd8-49c2-b148-4870950d210f, tlp:white, atributo url |
| MISP-0187 | url | alerta | limpio | 10 | MISP CIRCL, evento 5742c663-8c20-4538-810c-4576950d210f, tlp:white, atributo url |
| MISP-0188 | url | alerta | limpio | 10 | MISP CIRCL, evento 57608399-aa20-4d2c-b03d-4a69950d210f, tlp:white, atributo url |
| MISP-0189 | url | alerta | limpio | 10 | MISP CIRCL, evento 57bd7251-390c-4ee2-accd-4f69950d210f, tlp:white, atributo url |
| MISP-0190 | url | alerta | limpio | 10 | MISP CIRCL, evento 58c06aeb-ea6c-48ee-a973-489502de0b81, tlp:white, atributo url |
| MISP-0191 | url | alerta | limpio | 10 | MISP CIRCL, evento 586ccbb7-3b08-4fdb-a034-4a8b950d210f, tlp:white, atributo url |
| MISP-0192 | url | alerta | limpio | 10 | MISP CIRCL, evento 5bec8d43-b990-4129-a9f4-45d08064ab0b, tlp:white, atributo url |
| MISP-0193 | url | alerta | limpio | 10 | MISP CIRCL, evento 57469dce-e55c-4edc-8e0b-43a6950d210f, tlp:white, atributo url |
| MISP-0194 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ea66db-7dd0-4c43-823f-4d2a950d210f, tlp:white, atributo url |
| MISP-0195 | url | alerta | limpio | 10 | MISP CIRCL, evento 578e2285-12cc-4a15-b078-4b74950d210f, tlp:white, atributo url |
| MISP-0196 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ee144e-ad24-4175-ba0e-4943950d210f, tlp:white, atributo url |
| MISP-0197 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e92123-fd6c-44cc-a842-42c0950d210f, tlp:white, atributo url |
| MISP-0198 | url | alerta | limpio | 10 | MISP CIRCL, evento 593a6d56-c9d4-44a5-af47-4b68950d210f, tlp:white, atributo url |
| MISP-0199 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a607314-de88-4309-ba06-c4a9950d210f, tlp:white, atributo url |
| MISP-0200 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a0451b3-211c-45f2-ac24-403d950d210f, tlp:white, atributo url |
| MISP-0201 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c98935-5fdc-4632-8d61-4af1950d210f, tlp:white, atributo url |
| MISP-0202 | url | alerta | limpio | 10 | MISP CIRCL, evento 59282a08-aec8-49e7-932a-45d3950d210f, tlp:white, atributo url |
| MISP-0203 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a04510c-b2d0-467b-97a3-75a9950d210f, tlp:white, atributo url |
| MISP-0204 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c06b68-3140-4c25-9335-4724950d210f, tlp:white, atributo url |
| MISP-0205 | url | alerta | alerta | 35 | MISP CIRCL, evento 59d5fdbb-df78-497f-8037-4f11950d210f, tlp:white, atributo url |
| MISP-0206 | url | alerta | limpio | 10 | MISP CIRCL, evento 5744128d-ede0-41a8-8497-41f0950d210f, tlp:white, atributo url |
| MISP-0207 | url | alerta | alerta | 25 | MISP CIRCL, evento 592c3d78-98c8-4d15-bf25-4522950d210f, tlp:white, atributo url |
| MISP-0208 | url | alerta | alerta | 35 | MISP CIRCL, evento 5e2c4c13-1f64-4e4e-8165-4801950d210f, tlp:white, atributo url |
| MISP-0209 | url | alerta | limpio | 10 | MISP CIRCL, evento 58c06aeb-ea6c-48ee-a973-489502de0b81, tlp:white, atributo url |
| MISP-0210 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d6c85d-01c8-41ba-8ec2-40e7950d210f, tlp:white, atributo url |
| MISP-0211 | url | alerta | limpio | 10 | MISP CIRCL, evento 578cca12-1490-4cee-85de-4c29950d210f, tlp:white, atributo url |
| MISP-0212 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c43d9b-61a4-43b7-985b-4558950d210f, tlp:white, atributo url |
| MISP-0213 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c9fbf8-5908-4837-a5e7-4724950d210f, tlp:white, atributo url |
| MISP-0214 | url | alerta | limpio | 10 | MISP CIRCL, evento 57bd9b3a-c354-481c-b414-424e950d210f, tlp:white, atributo url |
| MISP-0215 | url | alerta | limpio | 10 | MISP CIRCL, evento 57721299-5610-4220-97b0-4329950d210f, tlp:white, atributo url |
| MISP-0216 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a044ec0-f460-4e39-921e-cda3950d210f, tlp:white, atributo url |
| MISP-0217 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c56225-d8d0-4c83-bfc5-403e950d210f, tlp:white, atributo url |
| MISP-0218 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c56158-c3e8-47e0-bc9f-4d02950d210f, tlp:white, atributo url |
| MISP-0219 | url | alerta | limpio | 0 | MISP CIRCL, evento 482a37ad-cfaf-41cc-9bef-b3829dde3b3f, tlp:clear, atributo url |
| MISP-0220 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ccca18-b2fc-4249-8c20-49fd950d210f, tlp:white, atributo url |
| MISP-0221 | url | alerta | limpio | 0 | MISP CIRCL, evento 58ab3fb6-6c3c-49e3-8294-b3f202de0b81, tlp:white, atributo url |
| MISP-0222 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a0066bf-f9bc-478a-afee-4410950d210f, tlp:white, atributo url |
| MISP-0223 | url | alerta | limpio | 10 | MISP CIRCL, evento 57cd5a06-59e0-44a8-9200-3306950d210f, tlp:white, atributo url |
| MISP-0224 | url | alerta | limpio | 10 | MISP CIRCL, evento 59de12ce-625c-4b9a-95fb-fc5b950d210f, tlp:white, atributo url |
| MISP-0225 | url | alerta | limpio | 10 | MISP CIRCL, evento 591bfbca-a168-4ca0-b1d8-4c14950d210f, tlp:white, atributo url |
| MISP-0226 | url | alerta | limpio | 10 | MISP CIRCL, evento 596f5959-4fd4-4d5c-9878-46e3950d210f, tlp:white, atributo url |
| MISP-0227 | url | alerta | limpio | 10 | MISP CIRCL, evento 593fe37d-e2e4-49e7-9f18-5726950d210f, tlp:white, atributo url |
| MISP-0228 | url | alerta | limpio | 10 | MISP CIRCL, evento 55db9387-6a70-4fdd-8fee-6e76950d210b, tlp:white, atributo url |
| MISP-0229 | url | alerta | limpio | 14 | MISP CIRCL, evento 59b7f2a6-e0bc-431c-af2f-4b18950d210f, tlp:white, atributo url |
| MISP-0230 | url | alerta | limpio | 10 | MISP CIRCL, evento 57f74bd6-915c-43db-8a24-4d93950d210f, tlp:white, atributo url |
| MISP-0231 | url | alerta | alerta | 25 | MISP CIRCL, evento 58d3f093-d6f4-44d1-93ac-3449950d210f, tlp:white, atributo url |
| MISP-0232 | url | alerta | limpio | 10 | MISP CIRCL, evento 593fe37d-e2e4-49e7-9f18-5726950d210f, tlp:white, atributo url |
| MISP-0233 | url | alerta | alerta | 35 | MISP CIRCL, evento 56f29500-187c-4051-a321-4aba950d210f, tlp:white, atributo url |
| MISP-0234 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c4240d-f048-4702-9aed-800e950d210f, tlp:white, atributo url |
| MISP-0235 | url | alerta | limpio | 10 | MISP CIRCL, evento 57874883-feb8-4538-9f4c-472c950d210f, tlp:white, atributo url |
| MISP-0236 | url | alerta | alerta | 25 | MISP CIRCL, evento 561d86b1-3fdc-4229-84dd-1048950d210b, tlp:white, atributo url |
| MISP-0237 | url | alerta | alerta | 35 | MISP CIRCL, evento 56e6c7d5-4240-4640-a214-4bef950d210f, tlp:white, atributo url |
| MISP-0238 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c42744-662c-4f6e-bd21-7d2e950d210f, tlp:white, atributo url |
| MISP-0239 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a044ec0-f460-4e39-921e-cda3950d210f, tlp:white, atributo url |
| MISP-0240 | url | alerta | limpio | 10 | MISP CIRCL, evento 57db9b97-4ad8-41d7-8c98-4cbb950d210f, tlp:white, atributo url |
| MISP-0241 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d15dca-ccd0-4e18-b2c5-e6b5950d210f, tlp:white, atributo url |
| MISP-0242 | url | alerta | limpio | 10 | MISP CIRCL, evento 59cdf517-df58-40ed-bb9f-47bb950d210f, tlp:white, atributo url |
| MISP-0243 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c56211-995c-4d44-90e7-4de1950d210f, tlp:white, atributo url |
| MISP-0244 | url | alerta | alerta | 60 | MISP CIRCL, evento 564264fe-1794-4894-878f-68b5950d210b, tlp:white, atributo url |
| MISP-0245 | url | alerta | limpio | 10 | MISP CIRCL, evento 5851355e-eb60-4bfb-8cea-6e01950d210f, tlp:white, atributo url |
| MISP-0246 | url | alerta | limpio | 10 | MISP CIRCL, evento 5af5a58a-66f4-4eaf-b946-59320acd0835, tlp:white, atributo url |
| MISP-0247 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d3797c-e740-4fba-9d1b-4164950d210f, tlp:white, atributo url |
| MISP-0248 | url | alerta | alerta | 35 | MISP CIRCL, evento 594e5f0a-da78-4d3c-b9d4-4f8502de0b81, tlp:white, atributo url |
| MISP-0249 | url | alerta | limpio | 10 | MISP CIRCL, evento 5851355e-eb60-4bfb-8cea-6e01950d210f, tlp:white, atributo url |
| MISP-0250 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d283a1-9528-4be3-9553-46e5950d210f, tlp:white, atributo url |
| MISP-0251 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d771e1-db74-4d94-97d4-d899950d210f, tlp:white, atributo url |
| MISP-0252 | url | alerta | alerta | 35 | MISP CIRCL, evento 5cc410a0-be10-4990-acf6-44cc02de0b81, tlp:white, atributo url |
| MISP-0253 | url | alerta | limpio | 10 | MISP CIRCL, evento 56425772-8500-45c6-9575-6056950d210b, tlp:white, atributo url |
| MISP-0254 | url | alerta | alerta | 35 | MISP CIRCL, evento 5739b34f-01ac-4e80-a403-4a1502de0b81, tlp:white, atributo url |
| MISP-0255 | url | alerta | limpio | 10 | MISP CIRCL, evento 57f239a3-9ac0-4261-8678-73f0950d210f, tlp:white, atributo url |
| MISP-0256 | url | alerta | limpio | 10 | MISP CIRCL, evento 57dba07b-c36c-4d98-88ac-450e950d210f, tlp:white, atributo url |
| MISP-0257 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c56149-8ec4-4490-996e-df79950d210f, tlp:white, atributo url |
| MISP-0258 | url | alerta | limpio | 10 | MISP CIRCL, evento 5ca71f6e-3ee8-4013-8a5f-4171950d210f, tlp:white, atributo url |
| MISP-0259 | url | alerta | alerta | 35 | MISP CIRCL, evento 5adeed17-3124-41c1-91b9-4a97950d210f, tlp:white, atributo url |
| MISP-0260 | url | alerta | limpio | 10 | MISP CIRCL, evento 5deea6f2-568c-4fe3-a457-0d230a0a019b, tlp:white, atributo url |
| MISP-0261 | url | alerta | limpio | 10 | MISP CIRCL, evento 57dba07b-c36c-4d98-88ac-450e950d210f, tlp:white, atributo url |
| MISP-0262 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b72bf0a-a300-4b09-9755-a4b00acd0835, tlp:white, atributo url |
| MISP-0263 | url | alerta | limpio | 10 | MISP CIRCL, evento 56fad784-e8ec-4dcf-9384-47bf02de0b81, tlp:white, atributo url |
| MISP-0264 | url | alerta | alerta | 35 | MISP CIRCL, evento 57cfbf0c-c790-4257-8b1e-06cc950d210f, tlp:white, atributo url |
| MISP-0265 | url | alerta | alerta | 35 | MISP CIRCL, evento 59e9ec59-a888-48e4-afb4-441602de0b81, tlp:white, atributo url |
| MISP-0266 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e95df6-ed08-469a-9a5d-4fc6950d210f, tlp:white, atributo url |
| MISP-0267 | url | alerta | limpio | 10 | MISP CIRCL, evento 593a7cae-4748-4556-b20e-4644950d210f, tlp:white, atributo url |
| MISP-0268 | url | alerta | limpio | 10 | MISP CIRCL, evento 599fc448-9ed0-46eb-89ae-93c2950d210f, tlp:white, atributo url |
| MISP-0269 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a044fae-c0b0-45d4-8f7e-75a9950d210f, tlp:white, atributo url |
| MISP-0270 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d21cf5-3d14-46f2-9845-4f7d950d210f, tlp:white, atributo url |
| MISP-0271 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ca3ba5-b2b0-4473-b296-ff74950d210f, tlp:white, atributo url |
| MISP-0272 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c42744-662c-4f6e-bd21-7d2e950d210f, tlp:white, atributo url |
| MISP-0273 | url | alerta | limpio | 10 | MISP CIRCL, evento 5aeffb23-79e0-4d58-acf9-4b28950d210f, tlp:white, atributo url |
| MISP-0274 | url | alerta | limpio | 10 | MISP CIRCL, evento 578601ff-dbd8-49c2-b148-4870950d210f, tlp:white, atributo url |
| MISP-0275 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b72bf0a-a300-4b09-9755-a4b00acd0835, tlp:white, atributo url |
| MISP-0276 | url | alerta | limpio | 10 | MISP CIRCL, evento 57482a58-58b0-42f8-bf2b-46b0950d210f, tlp:white, atributo url |
| MISP-0277 | url | alerta | alerta | 35 | MISP CIRCL, evento 5a5724c6-5e20-4d61-9ccb-4191950d210f, tlp:white, atributo url |
| MISP-0278 | url | alerta | alerta | 35 | MISP CIRCL, evento 59496390-0cf4-4bf9-a93a-e1c402de0b81, tlp:white, atributo url |
| MISP-0279 | url | alerta | limpio | 10 | MISP CIRCL, evento 560ad646-3e08-4331-87b2-cfb8950d210b, tlp:white, atributo url |
| MISP-0280 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ea09e0-64fc-4b61-b894-4d56950d210f, tlp:white, atributo url |
| MISP-0281 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c9fbf8-5908-4837-a5e7-4724950d210f, tlp:white, atributo url |
| MISP-0282 | url | alerta | limpio | 10 | MISP CIRCL, evento 5d3145a8-b2c4-49d7-9b5c-4f4368f8e8cf, tlp:white, atributo url |
| MISP-0283 | url | alerta | limpio | 10 | MISP CIRCL, evento 585251ea-ab8c-40bc-86e0-436b950d210f, tlp:white, atributo url |
| MISP-0284 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a37cd2b-208c-44c1-a08c-41d0950d210f, tlp:white, atributo url |
| MISP-0285 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a044f31-7dec-4bf7-b031-cc6f950d210f, tlp:white, atributo url |
| MISP-0286 | url | alerta | limpio | 10 | MISP CIRCL, evento b7a486af-8b67-4f58-873b-0ae25fea43e9, tlp:white, atributo url |
| MISP-0287 | url | alerta | alerta | 35 | MISP CIRCL, evento 55dc3064-fb18-481a-b837-58f2950d210b, tlp:white, atributo url |
| MISP-0288 | url | alerta | alerta | 50 | MISP CIRCL, evento 560c0a37-28c4-4654-a507-6221950d210b, tlp:white, atributo url |
| MISP-0289 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c6aa95-f274-4fcf-8007-b664950d210f, tlp:white, atributo url |
| MISP-0290 | url | alerta | limpio | 10 | MISP CIRCL, evento 59148a67-8914-4b6e-bc54-419b950d210f, tlp:white, atributo url |
| MISP-0291 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a7472e0-5d38-471f-8725-43ef950d210f, tlp:white, atributo url |
| MISP-0292 | url | alerta | alerta | 35 | MISP CIRCL, evento f6098894-bbc6-4ee8-adbb-fc99b4c86f04, tlp:clear, atributo url |
| MISP-0293 | url | alerta | limpio | 10 | MISP CIRCL, evento 5745b0f7-3af4-4b0f-aa89-456f950d210f, tlp:white, atributo url |
| MISP-0294 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a0451dc-4468-4b5a-9175-473a950d210f, tlp:white, atributo url |
| MISP-0295 | url | alerta | limpio | 10 | MISP CIRCL, evento 57fdfd37-72a8-4308-a5e2-4b98950d210f, tlp:white, atributo url |
| MISP-0296 | url | alerta | alerta | 35 | MISP CIRCL, evento 592c3d78-98c8-4d15-bf25-4522950d210f, tlp:white, atributo url |
| MISP-0297 | url | alerta | alerta | 44 | MISP CIRCL, evento 56e177ef-38cc-441b-a398-4f66950d210f, tlp:white, atributo url |
| MISP-0298 | url | alerta | limpio | 10 | MISP CIRCL, evento 57bd9b3a-c354-481c-b414-424e950d210f, tlp:white, atributo url |
| MISP-0299 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d91d75-0f30-4939-b8dd-48fd950d210f, tlp:white, atributo url |
| MISP-0300 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d15dca-ccd0-4e18-b2c5-e6b5950d210f, tlp:white, atributo url |
| MISP-0301 | url | alerta | alerta | 35 | MISP CIRCL, evento 5d9b5933-964c-433c-b84f-4c680a2fe004, tlp:white, atributo url |
| MISP-0302 | url | alerta | limpio | 10 | MISP CIRCL, evento 5744128d-ede0-41a8-8497-41f0950d210f, tlp:white, atributo url |
| MISP-0303 | url | alerta | limpio | 10 | MISP CIRCL, evento 59df77e7-2420-4c6c-bc2c-44ce950d210f, tlp:white, atributo url |
| MISP-0304 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c28f3a-fb10-480b-92df-4d79950d210f, tlp:white, atributo url |
| MISP-0305 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c28fbc-4cb4-45fd-9323-4f64950d210f, tlp:white, atributo url |
| MISP-0306 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d341f4-3ef0-4520-84dc-499c950d210f, tlp:white, atributo url |
| MISP-0307 | url | alerta | limpio | 10 | MISP CIRCL, evento 57860f63-fe44-4b95-b8b2-4839950d210f, tlp:white, atributo url |
| MISP-0308 | url | alerta | limpio | 0 | MISP CIRCL, evento 5d7dba44-67d4-4fad-b919-4c2d950d210f, tlp:white, atributo url |
| MISP-0309 | url | alerta | alerta | 25 | MISP CIRCL, evento 5dd6477f-5d64-4026-bb9f-4cff950d210f, tlp:white, atributo url |
| MISP-0310 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c7c0198-81b0-41d8-9839-4c4d02de0b81, tlp:white, atributo url |
| MISP-0311 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ce3d45-fc70-4852-bf6d-46e4950d210f, tlp:white, atributo url |
| MISP-0312 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c28fd3-6c10-44dd-b40d-46f5950d210f, tlp:white, atributo url |
| MISP-0313 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c067b5-4cf0-480d-9409-496d950d210f, tlp:white, atributo url |
| MISP-0314 | url | alerta | limpio | 0 | MISP CIRCL, evento 59aeaab2-3ea4-4b1a-b521-460a950d210f, tlp:white, atributo url |
| MISP-0315 | url | alerta | limpio | 10 | MISP CIRCL, evento 57bea9ac-bb00-4243-be64-bbe9950d210f, tlp:white, atributo url |
| MISP-0316 | url | alerta | limpio | 10 | MISP CIRCL, evento 57f26f87-fbc8-4b7b-be64-6e88950d210f, tlp:white, atributo url |
| MISP-0317 | url | alerta | alerta | 22 | MISP CIRCL, evento 5bec8d43-b990-4129-a9f4-45d08064ab0b, tlp:white, atributo url |
| MISP-0318 | url | alerta | limpio | 10 | MISP CIRCL, evento 59f0462f-41d4-47b4-9e1b-4a07950d210f, tlp:white, atributo url |
| MISP-0319 | url | alerta | alerta | 35 | MISP CIRCL, evento 56de9384-a9ac-42fe-9b69-49d1950d210f, tlp:white, atributo url |
| MISP-0320 | url | alerta | limpio | 10 | MISP CIRCL, evento 5bbe03c3-0ec0-4ee7-949b-4e3c950d210f, tlp:white, atributo url |
| MISP-0321 | url | alerta | alerta | 60 | MISP CIRCL, evento f42c106c-df01-47f3-bc36-16072ad63856, tlp:white, atributo url |
| MISP-0322 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c28fbc-4cb4-45fd-9323-4f64950d210f, tlp:white, atributo url |
| MISP-0323 | url | alerta | limpio | 10 | MISP CIRCL, evento 5774c987-1c30-4e78-a85d-c821950d210f, tlp:white, atributo url |
| MISP-0324 | url | alerta | limpio | 10 | MISP CIRCL, evento 5922e0ac-0314-43d5-b36e-4ac4950d210f, tlp:white, atributo url |
| MISP-0325 | url | alerta | limpio | 10 | MISP CIRCL, evento 57da503b-ae50-4ae2-8f34-1890950d210f, tlp:white, atributo url |
| MISP-0326 | url | alerta | limpio | 10 | MISP CIRCL, evento 57e0c08d-4330-42c0-9c8f-4c8d950d210f, tlp:white, atributo url |
| MISP-0327 | url | alerta | limpio | 10 | MISP CIRCL, evento 5790e667-46bc-453e-bb78-44d0950d210f, tlp:white, atributo url |
| MISP-0328 | url | alerta | limpio | 10 | MISP CIRCL, evento 5950fd85-deb8-4a7d-92c9-4ba8950d210f, tlp:white, atributo url |
| MISP-0329 | url | alerta | limpio | 10 | MISP CIRCL, evento 584003cf-ec58-48c8-933e-4172950d210f, tlp:white, atributo url |
| MISP-0330 | url | alerta | limpio | 14 | MISP CIRCL, evento 5950fd6b-2b68-42c6-9855-47cc950d210f, tlp:white, atributo url |
| MISP-0331 | url | alerta | alerta | 35 | MISP CIRCL, evento 5c463bd0-63bc-41f1-91dc-622168f8e8cf, tlp:white, atributo url |
| MISP-0332 | url | alerta | limpio | 10 | MISP CIRCL, evento 5c7c0198-81b0-41d8-9839-4c4d02de0b81, tlp:white, atributo url |
| MISP-0333 | url | alerta | limpio | 10 | MISP CIRCL, evento 5942404e-7c54-4842-8599-4037950d210f, tlp:white, atributo url |
| MISP-0334 | url | alerta | limpio | 10 | MISP CIRCL, evento 59525a0f-4584-40a8-82c7-420f950d210f, tlp:white, atributo url |
| MISP-0335 | url | alerta | alerta | 35 | MISP CIRCL, evento 5d9b5933-964c-433c-b84f-4c680a2fe004, tlp:white, atributo url |
| MISP-0336 | url | alerta | limpio | 10 | MISP CIRCL, evento 57bd7251-390c-4ee2-accd-4f69950d210f, tlp:white, atributo url |
| MISP-0337 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b61a496-b034-4321-9406-e0330acd0835, tlp:white, atributo url |
| MISP-0338 | url | alerta | limpio | 10 | MISP CIRCL, evento 59282a08-aec8-49e7-932a-45d3950d210f, tlp:white, atributo url |
| MISP-0339 | url | alerta | limpio | 10 | MISP CIRCL, evento 594252f6-6d34-496a-9746-413f950d210f, tlp:white, atributo url |
| MISP-0340 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a281c67-886c-4e97-a972-eca7950d210f, tlp:white, atributo url |
| MISP-0341 | url | alerta | limpio | 10 | MISP CIRCL, evento 57da503b-ae50-4ae2-8f34-1890950d210f, tlp:white, atributo url |
| MISP-0342 | url | alerta | limpio | 10 | MISP CIRCL, evento 57f239a3-9ac0-4261-8678-73f0950d210f, tlp:white, atributo url |
| MISP-0343 | url | alerta | alerta | 25 | MISP CIRCL, evento 5c0e7410-8460-486e-8f02-a11d950d210f, tlp:white, atributo url |
| MISP-0344 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d5fdbb-df78-497f-8037-4f11950d210f, tlp:white, atributo url |
| MISP-0345 | url | alerta | limpio | 10 | MISP CIRCL, evento 57860f63-fe44-4b95-b8b2-4839950d210f, tlp:white, atributo url |
| MISP-0346 | url | alerta | limpio | 0 | MISP CIRCL, evento 482a37ad-cfaf-41cc-9bef-b3829dde3b3f, tlp:clear, atributo url |
| MISP-0347 | url | alerta | alerta | 40 | MISP CIRCL, evento 57bea9ac-bb00-4243-be64-bbe9950d210f, tlp:white, atributo url |
| MISP-0348 | url | alerta | limpio | 10 | MISP CIRCL, evento 574549b7-23c0-4bf3-9183-466b950d210f, tlp:white, atributo url |
| MISP-0349 | url | alerta | alerta | 35 | MISP CIRCL, evento 5902dd26-4a34-4d46-be1f-45f8950d210f, tlp:white, atributo url |
| MISP-0350 | url | alerta | limpio | 10 | MISP CIRCL, evento 558401d3-130c-44db-a49a-42fa950d210b, tlp:white, atributo url |
| MISP-0351 | url | alerta | limpio | 10 | MISP CIRCL, evento 5950fd85-deb8-4a7d-92c9-4ba8950d210f, tlp:white, atributo url |
| MISP-0352 | url | alerta | limpio | 10 | MISP CIRCL, evento 57adad28-ac28-49f0-b8d5-7495950d210f, tlp:white, atributo url |
| MISP-0353 | url | alerta | alerta | 35 | MISP CIRCL, evento 56c44d9a-a738-4a22-9306-058c950d210f, tlp:white, atributo url |
| MISP-0354 | url | alerta | limpio | 10 | MISP CIRCL, evento 59bfc43f-c1ac-4a3b-b271-4420950d210f, tlp:white, atributo url |
| MISP-0355 | url | alerta | limpio | 10 | MISP CIRCL, evento 5d13be9e-bb04-4946-899d-409e02de0b81, tlp:white, atributo url |
| MISP-0356 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d91b04-fabc-46fe-8d05-441d950d210f, tlp:white, atributo url |
| MISP-0357 | url | alerta | limpio | 10 | MISP CIRCL, evento 5dc42bcc-a46c-42f4-b473-407e950d210f, tlp:white, atributo url |
| MISP-0358 | url | alerta | limpio | 10 | MISP CIRCL, evento 5af5a46d-52e8-4740-997c-56790acd0835, tlp:white, atributo url |
| MISP-0359 | url | alerta | limpio | 10 | MISP CIRCL, evento 57cfbf0c-c790-4257-8b1e-06cc950d210f, tlp:white, atributo url |
| MISP-0360 | url | alerta | limpio | 10 | MISP CIRCL, evento 599fc448-9ed0-46eb-89ae-93c2950d210f, tlp:white, atributo url |
| MISP-0361 | url | alerta | limpio | 10 | MISP CIRCL, evento 58e73aab-3530-44d8-94b7-4cbf950d210f, tlp:white, atributo url |
| MISP-0362 | url | alerta | limpio | 10 | MISP CIRCL, evento 591d566d-3ec0-4195-adb2-9f28950d210f, tlp:white, atributo url |
| MISP-0363 | url | alerta | limpio | 10 | MISP CIRCL, evento 57f26f87-fbc8-4b7b-be64-6e88950d210f, tlp:white, atributo url |
| MISP-0364 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b06a89d-64d4-4643-a41e-c25d0acd0835, tlp:white, atributo url |
| MISP-0365 | url | alerta | limpio | 10 | MISP CIRCL, evento 593a7cae-4748-4556-b20e-4644950d210f, tlp:white, atributo url |
| MISP-0366 | url | alerta | limpio | 10 | MISP CIRCL, evento 5d9b516c-e5f0-4e7c-a958-5d8c0a019371, tlp:white, atributo url |
| MISP-0367 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d8036b-cd24-431c-bfbf-4ff4950d210f, tlp:white, atributo url |
| MISP-0368 | url | alerta | limpio | 10 | MISP CIRCL, evento 5721cf79-61d8-4af9-8314-4756950d210f, tlp:white, atributo url |
| MISP-0369 | url | alerta | limpio | 10 | MISP CIRCL, evento 59318aac-4e04-4616-9682-43ff950d210f, tlp:white, atributo url |
| MISP-0370 | url | alerta | limpio | 10 | MISP CIRCL, evento 5786466b-896c-41f4-a39d-46d1950d210f, tlp:white, atributo url |
| MISP-0371 | url | alerta | limpio | 10 | MISP CIRCL, evento 57db9e5a-8178-469b-8e29-4e5d950d210f, tlp:white, atributo url |
| MISP-0372 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c6ac4c-c60c-4f79-a38f-b666950d210f, tlp:white, atributo url |
| MISP-0373 | url | alerta | limpio | 10 | MISP CIRCL, evento 59281443-312c-4b77-aef7-447d950d210f, tlp:white, atributo url |
| MISP-0374 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ee6fdf-1e58-4cbe-8de1-4287950d210f, tlp:white, atributo url |
| MISP-0375 | url | alerta | limpio | 14 | MISP CIRCL, evento 59b7cbde-92e8-4e1d-bd1d-4049950d210f, tlp:white, atributo url |
| MISP-0376 | url | alerta | limpio | 10 | MISP CIRCL, evento 5d13be9e-bb04-4946-899d-409e02de0b81, tlp:white, atributo url |
| MISP-0377 | url | alerta | alerta | 25 | MISP CIRCL, evento 5ba1d01f-27cc-438f-9cbc-4652950d210f, tlp:white, atributo url |
| MISP-0378 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a0f0f70-00bc-498e-9e24-47e3950d210f, tlp:white, atributo url |
| MISP-0379 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d2cf18-fa64-4a18-978e-4b6e950d210f, tlp:white, atributo url |
| MISP-0380 | url | alerta | limpio | 10 | MISP CIRCL, evento 593a418e-68ac-4876-b1e6-48be950d210f, tlp:white, atributo url |
| MISP-0381 | url | alerta | limpio | 10 | MISP CIRCL, evento 59bfc43f-c1ac-4a3b-b271-4420950d210f, tlp:white, atributo url |
| MISP-0382 | url | alerta | limpio | 10 | MISP CIRCL, evento 555ddeca-3ecc-40e3-9ebd-177c950d210b, tlp:white, atributo url |
| MISP-0383 | url | alerta | limpio | 10 | MISP CIRCL, evento 5915cbad-b9e4-4a33-8c7b-49be950d210f, tlp:white, atributo url |
| MISP-0384 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c7d398-3440-41b9-8339-4e1e950d210f, tlp:white, atributo url |
| MISP-0385 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c7d69f-2d14-4235-ad06-4b13950d210f, tlp:white, atributo url |
| MISP-0386 | url | alerta | limpio | 10 | MISP CIRCL, evento 5cf90c6c-b2f8-4cd0-afbc-49c7950d210f, tlp:white, atributo url |
| MISP-0387 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a5df98f-3ea4-4cd5-b1d5-47d5950d210f, tlp:white, atributo url |
| MISP-0388 | url | alerta | limpio | 0 | MISP CIRCL, evento e82f98b7-0734-44f9-99c4-1ac38805dbad, tlp:white, atributo url |
| MISP-0389 | url | alerta | alerta | 25 | MISP CIRCL, evento 56e87ebe-7b6c-4008-bcfd-42a302de0b81, tlp:white, atributo url |
| MISP-0390 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ddbaf9-3874-405c-b2e7-4770950d210f, tlp:white, atributo url |
| MISP-0391 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ea09e0-64fc-4b61-b894-4d56950d210f, tlp:white, atributo url |
| MISP-0392 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ddbaf9-3874-405c-b2e7-4770950d210f, tlp:white, atributo url |
| MISP-0393 | url | alerta | limpio | 10 | MISP CIRCL, evento 57dc1fe4-0d70-4dde-95fe-46e8950d210f, tlp:white, atributo url |
| MISP-0394 | url | alerta | limpio | 10 | MISP CIRCL, evento 5c9b46dc-f354-4e45-b44a-4966950d210f, tlp:white, atributo url |
| MISP-0395 | url | alerta | limpio | 14 | MISP CIRCL, evento 5b0528d1-30e8-498f-8fda-4560950d210f, tlp:white, atributo url |
| MISP-0396 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c56149-8ec4-4490-996e-df79950d210f, tlp:white, atributo url |
| MISP-0397 | url | alerta | limpio | 10 | MISP CIRCL, evento 593a6d56-c9d4-44a5-af47-4b68950d210f, tlp:white, atributo url |
| MISP-0398 | url | alerta | limpio | 0 | MISP CIRCL, evento 592bd021-fd44-4594-938f-915b950d210f, tlp:white, atributo url |
| MISP-0399 | url | alerta | alerta | 25 | MISP CIRCL, evento 591bfe00-bb40-4958-9c33-4b87950d210f, tlp:white, atributo url |
| MISP-0400 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a044feb-cda0-4844-b5f0-2214950d210f, tlp:white, atributo url |
| MISP-0401 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c5be78a-3908-47c4-bf7c-4487950d210f, tlp:white, atributo url |
| MISP-0402 | url | alerta | limpio | 10 | MISP CIRCL, evento 57dc1fe4-0d70-4dde-95fe-46e8950d210f, tlp:white, atributo url |
| MISP-0403 | url | alerta | limpio | 0 | MISP CIRCL, evento 5b44a06a-d458-497b-b05e-0c1e0acd0835, tlp:white, atributo url |
| MISP-0404 | url | alerta | alerta | 35 | MISP CIRCL, evento 5adeed17-3124-41c1-91b9-4a97950d210f, tlp:white, atributo url |
| MISP-0405 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a37cd2b-208c-44c1-a08c-41d0950d210f, tlp:white, atributo url |
| MISP-0406 | url | alerta | alerta | 35 | MISP CIRCL, evento 5af412ea-4254-4668-b1ea-44bc950d210f, tlp:white, atributo url |
| MISP-0407 | url | alerta | alerta | 35 | MISP CIRCL, evento 59f04995-3b8c-4cf0-b555-4b26950d210f, tlp:white, atributo url |
| MISP-0408 | url | alerta | limpio | 10 | MISP CIRCL, evento 5af2a95d-762c-4692-9843-4ab3950d210f, tlp:white, atributo url |
| MISP-0409 | url | alerta | limpio | 10 | MISP CIRCL, evento 593a42a0-7298-4e35-9443-4ed0950d210f, tlp:white, atributo url |
| MISP-0410 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d480ba-a7cc-4041-8470-4647950d210f, tlp:white, atributo url |
| MISP-0411 | url | alerta | alerta | 35 | MISP CIRCL, evento 5e2c4c13-1f64-4e4e-8165-4801950d210f, tlp:white, atributo url |
| MISP-0412 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c561be-c660-49d3-8193-e0c7950d210f, tlp:white, atributo url |
| MISP-0413 | url | alerta | limpio | 0 | MISP CIRCL, evento 3dd18ce2-fa55-4f0d-b88e-7d4144cb0dcb, tlp:white, atributo url |
| MISP-0414 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d8036b-cd24-431c-bfbf-4ff4950d210f, tlp:white, atributo url |
| MISP-0415 | url | alerta | limpio | 10 | MISP CIRCL, evento 593a41df-b920-4f52-bbc3-4abd950d210f, tlp:white, atributo url |
| MISP-0416 | url | alerta | alerta | 39 | MISP CIRCL, evento 5aaa8a97-0cac-48bd-877a-41b5950d210f, tlp:white, atributo url |
| MISP-0417 | url | alerta | alerta | 25 | MISP CIRCL, evento c5077ce0-6f6a-4f1a-b5b8-18c087806d07, tlp:clear, atributo url |
| MISP-0418 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c56225-d8d0-4c83-bfc5-403e950d210f, tlp:white, atributo url |
| MISP-0419 | url | alerta | limpio | 10 | MISP CIRCL, evento 5d9b516c-e5f0-4e7c-a958-5d8c0a019371, tlp:white, atributo url |
| MISP-0420 | url | alerta | limpio | 10 | MISP CIRCL, evento 59e87459-58e8-486d-98ab-432c950d210f, tlp:white, atributo url |
| MISP-0421 | url | alerta | limpio | 10 | MISP CIRCL, evento 566f49f8-1d78-4245-b80c-45b6950d210b, tlp:white, atributo url |
| MISP-0422 | url | alerta | limpio | 10 | MISP CIRCL, evento 57dfad33-41c0-4000-8d94-4149950d210f, tlp:white, atributo url |
| MISP-0423 | url | alerta | limpio | 0 | MISP CIRCL, evento 5e38d6d4-7d88-40ab-8313-4db80a0a020f, tlp:white, atributo url |
| MISP-0424 | url | alerta | alerta | 35 | MISP CIRCL, evento 56f93f55-e6d0-45c9-8109-74ad02de0b81, tlp:white, atributo url |
| MISP-0425 | url | alerta | alerta | 25 | MISP CIRCL, evento 59aeaab2-3ea4-4b1a-b521-460a950d210f, tlp:white, atributo url |
| MISP-0426 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c56158-c3e8-47e0-bc9f-4d02950d210f, tlp:white, atributo url |
| MISP-0427 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d25f8b-1a64-43b0-ab71-4ba1950d210f, tlp:white, atributo url |
| MISP-0428 | url | alerta | limpio | 10 | MISP CIRCL, evento 59e72f27-d8a8-4d67-988f-4a72950d210f, tlp:white, atributo url |
| MISP-0429 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c7d398-3440-41b9-8339-4e1e950d210f, tlp:white, atributo url |
| MISP-0430 | url | alerta | alerta | 25 | MISP CIRCL, evento 5a7472e0-5d38-471f-8725-43ef950d210f, tlp:white, atributo url |
| MISP-0431 | url | alerta | alerta | 35 | MISP CIRCL, evento 59282239-845c-495d-b3db-4ebb950d210f, tlp:white, atributo url |
| MISP-0432 | url | alerta | limpio | 14 | MISP CIRCL, evento 59a3c405-c348-4f7f-be23-4689950d210f, tlp:white, atributo url |
| MISP-0433 | url | alerta | limpio | 0 | MISP CIRCL, evento 5aa23875-d0dc-49d6-82a6-d309950d210f, tlp:white, atributo url |
| MISP-0434 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b58311f-df38-4c0f-a1dd-4655950d210f, tlp:white, atributo url |
| MISP-0435 | url | alerta | alerta | 25 | MISP CIRCL, evento 59b2544f-ada4-4fc3-9d6a-4165950d210f, tlp:white, atributo url |
| MISP-0436 | url | alerta | limpio | 0 | MISP CIRCL, evento 5b27bbde-0ba0-4bd3-ad7d-469c950d210f, tlp:white, atributo url |
| MISP-0437 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c56211-995c-4d44-90e7-4de1950d210f, tlp:white, atributo url |
| MISP-0438 | url | alerta | limpio | 10 | MISP CIRCL, evento 594252f6-6d34-496a-9746-413f950d210f, tlp:white, atributo url |
| MISP-0439 | url | alerta | alerta | 25 | MISP CIRCL, evento 5997e84c-58b8-4652-a5cc-7d9602de0b81, tlp:white, atributo url |
| MISP-0440 | url | alerta | alerta | 39 | MISP CIRCL, evento 5b6d858f-6cb0-4a06-b826-57f5950d210f, tlp:white, atributo url |
| MISP-0441 | url | alerta | alerta | 35 | MISP CIRCL, evento 57d24ef7-1258-4e36-a571-43c9950d210f, tlp:white, atributo url |
| MISP-0442 | url | alerta | limpio | 10 | MISP CIRCL, evento 34493f6d-9441-45df-9cb4-4de473709081, tlp:white, atributo url |
| MISP-0443 | url | alerta | limpio | 10 | MISP CIRCL, evento 57dfad33-41c0-4000-8d94-4149950d210f, tlp:white, atributo url |
| MISP-0444 | url | alerta | limpio | 10 | MISP CIRCL, evento 57b5b7eb-208c-4c32-ae59-4ec2950d210f, tlp:white, atributo url |
| MISP-0445 | url | alerta | limpio | 10 | MISP CIRCL, evento 59f07791-b430-4a85-97c8-452d950d210f, tlp:white, atributo url |
| MISP-0446 | url | alerta | alerta | 33 | MISP CIRCL, evento 5c9a14a9-fdb0-4cc9-bd13-4cbf950d210f, tlp:white, atributo url |
| MISP-0447 | url | alerta | limpio | 10 | MISP CIRCL, evento 59cb4da3-c614-4e43-a0aa-4989950d210f, tlp:white, atributo url |
| MISP-0448 | url | alerta | limpio | 10 | MISP CIRCL, evento 59f6f4a5-0e10-4c36-9c71-5690c25ed030, tlp:white, atributo url |
| MISP-0449 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a607314-de88-4309-ba06-c4a9950d210f, tlp:white, atributo url |
| MISP-0450 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a26b77f-6250-4b25-bd53-4496950d210f, tlp:white, atributo url |
| MISP-0451 | url | alerta | limpio | 10 | MISP CIRCL, evento 59f04995-3b8c-4cf0-b555-4b26950d210f, tlp:white, atributo url |
| MISP-0452 | url | alerta | limpio | 10 | MISP CIRCL, evento 593a41df-b920-4f52-bbc3-4abd950d210f, tlp:white, atributo url |
| MISP-0453 | url | alerta | limpio | 10 | MISP CIRCL, evento 59a4fb50-e07c-48d8-b0c8-483c950d210f, tlp:white, atributo url |
| MISP-0454 | url | alerta | limpio | 0 | MISP CIRCL, evento 5b44a06a-d458-497b-b05e-0c1e0acd0835, tlp:white, atributo url |
| MISP-0455 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a0451dc-4468-4b5a-9175-473a950d210f, tlp:white, atributo url |
| MISP-0456 | url | alerta | limpio | 0 | MISP CIRCL, evento f42c106c-df01-47f3-bc36-16072ad63856, tlp:white, atributo url |
| MISP-0457 | url | alerta | limpio | 10 | MISP CIRCL, evento 59dce1ec-b998-42ad-ba4f-48a4950d210f, tlp:white, atributo url |
| MISP-0458 | url | alerta | limpio | 10 | MISP CIRCL, evento 57e0c08d-4330-42c0-9c8f-4c8d950d210f, tlp:white, atributo url |
| MISP-0459 | url | alerta | limpio | 10 | MISP CIRCL, evento 5721c2e4-05ec-4af3-9264-411b950d210f, tlp:white, atributo url |
| MISP-0460 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a5df98f-3ea4-4cd5-b1d5-47d5950d210f, tlp:white, atributo url |
| MISP-0461 | url | alerta | alerta | 35 | MISP CIRCL, evento 570b9eee-6f60-41d4-bd1b-40d2950d210f, tlp:white, atributo url |
| MISP-0462 | url | alerta | limpio | 10 | MISP CIRCL, evento 566f49f8-1d78-4245-b80c-45b6950d210b, tlp:white, atributo url |
| MISP-0463 | url | alerta | limpio | 10 | MISP CIRCL, evento 5bc60f40-929c-4fed-b93d-44e9950d210f, tlp:white, atributo url |
| MISP-0464 | url | alerta | limpio | 10 | MISP CIRCL, evento 594a5e89-05fc-40b3-bf5a-4c9b950d210f, tlp:white, atributo url |
| MISP-0465 | url | alerta | alerta | 60 | MISP CIRCL, evento 564264fe-1794-4894-878f-68b5950d210b, tlp:white, atributo url |
| MISP-0466 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c8f958-be58-46da-8a21-4c5f950d210f, tlp:white, atributo url |
| MISP-0467 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b115d30-5fe8-4016-a4d5-5fb80acd0835, tlp:white, atributo url |
| MISP-0468 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d24ef7-1258-4e36-a571-43c9950d210f, tlp:white, atributo url |
| MISP-0469 | url | alerta | alerta | 35 | MISP CIRCL, evento 57b4b374-aa14-40c1-9518-4dde02de0b81, tlp:white, atributo url |
| MISP-0470 | url | alerta | limpio | 10 | MISP CIRCL, evento 5bc60f40-929c-4fed-b93d-44e9950d210f, tlp:white, atributo url |
| MISP-0471 | url | alerta | limpio | 10 | MISP CIRCL, evento 555ddeca-3ecc-40e3-9ebd-177c950d210b, tlp:white, atributo url |
| MISP-0472 | url | alerta | limpio | 0 | MISP CIRCL, evento 5da8181a-37f4-4da7-b1bb-4c54950d210f, tlp:white, atributo url |
| MISP-0473 | url | alerta | limpio | 0 | MISP CIRCL, evento 1b2b6e15-3655-4648-afcb-c93214187736, tlp:white, atributo url |
| MISP-0474 | url | alerta | alerta | 35 | MISP CIRCL, evento 592c3a88-9578-4f8a-8540-4fa5950d210f, tlp:white, atributo url |
| MISP-0475 | url | alerta | limpio | 14 | MISP CIRCL, evento 555cacaa-4a44-43f0-909e-919a950d210b, tlp:white, atributo url |
| MISP-0476 | url | alerta | alerta | 43 | MISP CIRCL, evento 5adf7b6e-eb68-43dc-8a49-47b1950d210f, tlp:white, atributo url |
| MISP-0477 | url | alerta | alerta | 50 | MISP CIRCL, evento 560c0a37-28c4-4654-a507-6221950d210b, tlp:white, atributo url |
| MISP-0478 | url | alerta | alerta | 40 | MISP CIRCL, evento 58b59c8c-faa8-4919-97cf-4af602de0b81, tlp:white, atributo url |
| MISP-0479 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a045167-9e00-4562-95ea-4f67950d210f, tlp:white, atributo url |
| MISP-0480 | url | alerta | limpio | 10 | MISP CIRCL, evento 58806a6c-14a4-49a9-8d6c-49e6950d210f, tlp:white, atributo url |
| MISP-0481 | url | alerta | limpio | 10 | MISP CIRCL, evento 574549b7-23c0-4bf3-9183-466b950d210f, tlp:white, atributo url |
| MISP-0482 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d9227b-d318-4c5a-9045-4fc3950d210f, tlp:white, atributo url |
| MISP-0483 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a5724c6-5e20-4d61-9ccb-4191950d210f, tlp:white, atributo url |
| MISP-0484 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c8f958-be58-46da-8a21-4c5f950d210f, tlp:white, atributo url |
| MISP-0485 | url | alerta | limpio | 10 | MISP CIRCL, evento 5dc42bcc-a46c-42f4-b473-407e950d210f, tlp:white, atributo url |
| MISP-0486 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a4c917d-b144-44cc-b046-4e53950d210f, tlp:white, atributo url |
| MISP-0487 | url | alerta | limpio | 10 | MISP CIRCL, evento 591bfe00-bb40-4958-9c33-4b87950d210f, tlp:white, atributo url |
| MISP-0488 | url | alerta | limpio | 10 | MISP CIRCL, evento 57dab16c-f32c-4634-b9f1-1b70950d210f, tlp:white, atributo url |
| MISP-0489 | url | alerta | limpio | 10 | MISP CIRCL, evento 599bfa79-e7e0-44a9-a0fb-5bfb950d210f, tlp:white, atributo url |
| MISP-0490 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e2a7d9-097c-4fae-9f76-4cac950d210f, tlp:white, atributo url |
| MISP-0491 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d5e1fe-30f4-48ee-8b75-dabd950d210f, tlp:white, atributo url |
| MISP-0492 | url | alerta | limpio | 10 | MISP CIRCL, evento 593e830b-a7e0-481c-b1a1-4390950d210f, tlp:white, atributo url |
| MISP-0493 | url | alerta | limpio | 10 | MISP CIRCL, evento 59525a0f-4584-40a8-82c7-420f950d210f, tlp:white, atributo url |
| MISP-0494 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a281c67-886c-4e97-a972-eca7950d210f, tlp:white, atributo url |
| MISP-0495 | url | alerta | alerta | 25 | MISP CIRCL, evento 56e87ebe-7b6c-4008-bcfd-42a302de0b81, tlp:white, atributo url |
| MISP-0496 | url | alerta | alerta | 60 | MISP CIRCL, evento 5bcdcd27-03e4-4118-9f82-46c3950d210f, tlp:white, atributo url |
| MISP-0497 | url | alerta | limpio | 10 | MISP CIRCL, evento 5900a0d3-4c08-4f82-a9ae-2c2f950d210f, tlp:white, atributo url |
| MISP-0498 | url | alerta | limpio | 10 | MISP CIRCL, evento 58e3f451-6ff8-4bf1-8412-4e5a950d210f, tlp:white, atributo url |
| MISP-0499 | url | alerta | alerta | 35 | MISP CIRCL, evento 5721c2e4-05ec-4af3-9264-411b950d210f, tlp:white, atributo url |
| MISP-0500 | url | alerta | limpio | 14 | MISP CIRCL, evento 59a3c405-c348-4f7f-be23-4689950d210f, tlp:white, atributo url |
| MISP-0501 | url | alerta | alerta | 60 | MISP CIRCL, evento 5846b21a-e1b8-473c-b82d-456c950d210f, tlp:white, atributo url |
| MISP-0502 | url | alerta | limpio | 10 | MISP CIRCL, evento 5915cbad-b9e4-4a33-8c7b-49be950d210f, tlp:white, atributo url |
| MISP-0503 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ceb43f-b180-449b-a0d6-4afe950d210f, tlp:white, atributo url |
| MISP-0504 | url | alerta | limpio | 0 | MISP CIRCL, evento 592bd021-fd44-4594-938f-915b950d210f, tlp:white, atributo url |
| MISP-0505 | url | alerta | limpio | 0 | MISP CIRCL, evento 5e6793ed-2868-4474-a485-42210a0a020f, tlp:white, atributo url |
| MISP-0506 | url | alerta | limpio | 10 | MISP CIRCL, evento 5742c663-8c20-4538-810c-4576950d210f, tlp:white, atributo url |
| MISP-0507 | url | alerta | limpio | 10 | MISP CIRCL, evento 5847c9b1-9114-4e0c-afe8-d9c6950d210f, tlp:white, atributo url |
| MISP-0508 | url | alerta | alerta | 25 | MISP CIRCL, evento 5cbc6f5e-a058-4a70-ba80-4b8902de0b81, tlp:white, atributo url |
| MISP-0509 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c9b92ae-0428-46ef-9ced-4d47950d210f, tlp:white, atributo url |
| MISP-0510 | url | alerta | alerta | 25 | MISP CIRCL, evento 5943a31f-8a90-4206-b02e-4b5b950d210f, tlp:white, atributo url |
| MISP-0511 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a4c911b-1954-4fe4-bb40-496a950d210f, tlp:white, atributo url |
| MISP-0512 | url | alerta | limpio | 10 | MISP CIRCL, evento 591d566d-3ec0-4195-adb2-9f28950d210f, tlp:white, atributo url |
| MISP-0513 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a0066bf-f9bc-478a-afee-4410950d210f, tlp:white, atributo url |
| MISP-0514 | url | alerta | limpio | 4 | MISP CIRCL, evento 2ec1f538-1915-4636-8b38-101cb1efce5e, tlp:white, atributo url |
| MISP-0515 | url | alerta | limpio | 10 | MISP CIRCL, evento 59db5cbe-a944-425b-b60a-473b950d210f, tlp:white, atributo url |
| MISP-0516 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c5be78a-3908-47c4-bf7c-4487950d210f, tlp:white, atributo url |
| MISP-0517 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a3bc375-9994-4da9-81c8-4ae4950d210f, tlp:white, atributo url |
| MISP-0518 | url | alerta | alerta | 35 | MISP CIRCL, evento 5cc410a0-be10-4990-acf6-44cc02de0b81, tlp:white, atributo url |
| MISP-0519 | url | alerta | limpio | 10 | MISP CIRCL, evento 1c4e9e86-eff3-485f-aa1d-1bff68101b14, tlp:white, atributo url |
| MISP-0520 | url | alerta | limpio | 10 | MISP CIRCL, evento 593a42a0-7298-4e35-9443-4ed0950d210f, tlp:white, atributo url |
| MISP-0521 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c6cb1f-5d40-49cc-a24a-4cb2950d210f, tlp:white, atributo url |
| MISP-0522 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d480ba-a7cc-4041-8470-4647950d210f, tlp:white, atributo url |
| MISP-0523 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a0f0f70-00bc-498e-9e24-47e3950d210f, tlp:white, atributo url |
| MISP-0524 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ca3ba5-b2b0-4473-b296-ff74950d210f, tlp:white, atributo url |
| MISP-0525 | url | alerta | alerta | 35 | MISP CIRCL, evento 56f29500-187c-4051-a321-4aba950d210f, tlp:white, atributo url |
| MISP-0526 | url | alerta | limpio | 10 | MISP CIRCL, evento 59148a67-8914-4b6e-bc54-419b950d210f, tlp:white, atributo url |
| MISP-0527 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a4c914e-c1b0-4d17-99d7-41c2950d210f, tlp:white, atributo url |
| MISP-0528 | url | alerta | limpio | 10 | MISP CIRCL, evento 59e8c165-4460-4066-baa8-35d6950d210f, tlp:white, atributo url |
| MISP-0529 | url | alerta | limpio | 10 | MISP CIRCL, evento 5721bfc3-7090-4109-b492-453b950d210f, tlp:white, atributo url |
| MISP-0530 | url | alerta | limpio | 10 | MISP CIRCL, evento 5721bfc3-7090-4109-b492-453b950d210f, tlp:white, atributo url |
| MISP-0531 | url | alerta | limpio | 10 | MISP CIRCL, evento 5898d6f2-7bd4-4dca-8f4a-4c6cfe92b726, tlp:white, atributo url |
| MISP-0532 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d25f8b-1a64-43b0-ab71-4ba1950d210f, tlp:white, atributo url |
| MISP-0533 | url | alerta | limpio | 10 | MISP CIRCL, evento 56425772-8500-45c6-9575-6056950d210b, tlp:white, atributo url |
| MISP-0534 | url | alerta | limpio | 10 | MISP CIRCL, evento 578cde89-5064-4b29-96c5-45e6950d210f, tlp:white, atributo url |
| MISP-0535 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ef2c5a-eed8-4b10-88c4-4685950d210f, tlp:white, atributo url |
| MISP-0536 | url | alerta | alerta | 35 | MISP CIRCL, evento df7b7020-9f17-4a3c-9824-1baa4ff67cb1, tlp:clear, atributo url |
| MISP-0537 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a045167-9e00-4562-95ea-4f67950d210f, tlp:white, atributo url |
| MISP-0538 | url | alerta | alerta | 60 | MISP CIRCL, evento 5cea4d65-d448-4e7c-af4a-4fe3950d210f, tlp:white, atributo url |
| MISP-0539 | url | alerta | limpio | 0 | MISP CIRCL, evento 568e62b7-0930-4398-a617-4147950d210f, tlp:white, atributo url |
| MISP-0540 | url | alerta | limpio | 10 | MISP CIRCL, evento 58806a6c-14a4-49a9-8d6c-49e6950d210f, tlp:white, atributo url |
| MISP-0541 | url | alerta | limpio | 15 | MISP CIRCL, evento 5af9eb11-bba8-46ab-acc0-b75e0acd0835, tlp:white, atributo url |
| MISP-0542 | url | alerta | limpio | 0 | MISP CIRCL, evento 58867f60-ca5c-4658-a1d5-472f02de0b81, tlp:white, atributo url |
| MISP-0543 | url | alerta | limpio | 10 | MISP CIRCL, evento 5943a31f-8a90-4206-b02e-4b5b950d210f, tlp:white, atributo url |
| MISP-0544 | url | alerta | limpio | 10 | MISP CIRCL, evento 19b55cd3-2c7f-4bb5-805c-308b412958b0, tlp:white, atributo url |
| MISP-0545 | url | alerta | limpio | 10 | MISP CIRCL, evento 577bcda2-5e64-43a9-9b1c-4609950d210f, tlp:white, atributo url |
| MISP-0546 | url | alerta | limpio | 10 | MISP CIRCL, evento 5c00e9b7-50ac-4aa7-b893-4a63950d210f, tlp:white, atributo url |
| MISP-0547 | url | alerta | limpio | 0 | MISP CIRCL, evento 58a8e2b1-1010-47bc-ad21-b98e0288426a, tlp:white, atributo url |
| MISP-0548 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c561be-c660-49d3-8193-e0c7950d210f, tlp:white, atributo url |
| MISP-0549 | url | alerta | limpio | 10 | MISP CIRCL, evento 582aae88-202c-45ef-b8e9-4e61950d210f, tlp:white, atributo url |
| MISP-0550 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ccca18-b2fc-4249-8c20-49fd950d210f, tlp:white, atributo url |
| MISP-0551 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d6b9d9-5b3c-4d03-b7a7-4ed2950d210f, tlp:white, atributo url |
| MISP-0552 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b58330e-b924-4828-b3a5-4986950d210f, tlp:white, atributo url |
| MISP-0553 | url | alerta | alerta | 35 | MISP CIRCL, evento 56313c70-0d5c-43d9-9e27-47c6950d210b, tlp:white, atributo url |
| MISP-0554 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d94b0f-ffd4-4363-945d-45f0950d210f, tlp:white, atributo url |
| MISP-0555 | url | alerta | limpio | 10 | MISP CIRCL, evento 584003cf-ec58-48c8-933e-4172950d210f, tlp:white, atributo url |
| MISP-0556 | url | alerta | limpio | 0 | MISP CIRCL, evento 5a2cec1b-7f7c-4e23-bd7f-40be02de0b81, tlp:white, atributo url |
| MISP-0557 | url | alerta | limpio | 0 | MISP CIRCL, evento 5836e0bd-461c-4b54-afba-4448950d210f, tlp:white, atributo url |
| MISP-0558 | url | alerta | alerta | 35 | MISP CIRCL, evento 5773639a-f104-49a0-b26c-4228950d210f, tlp:white, atributo url |
| MISP-0559 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c7d69f-2d14-4235-ad06-4b13950d210f, tlp:white, atributo url |
| MISP-0560 | url | alerta | alerta | 35 | MISP CIRCL, evento df7b7020-9f17-4a3c-9824-1baa4ff67cb1, tlp:clear, atributo url |
| MISP-0561 | url | alerta | limpio | 10 | MISP CIRCL, evento 56eac220-9900-4d35-bb22-461b950d210f, tlp:white, atributo url |
| MISP-0562 | url | alerta | limpio | 10 | MISP CIRCL, evento 581fadbd-7acc-4907-9133-4380950d210f, tlp:white, atributo url |
| MISP-0563 | url | alerta | limpio | 10 | MISP CIRCL, evento 57dff9a6-b4b0-4e79-9271-4a10950d210f, tlp:white, atributo url |
| MISP-0564 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ee6fdf-1e58-4cbe-8de1-4287950d210f, tlp:white, atributo url |
| MISP-0565 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a26b911-af14-4c92-86a9-446c950d210f, tlp:white, atributo url |
| MISP-0566 | url | alerta | alerta | 25 | MISP CIRCL, evento 57931fd5-3c78-4dab-b1e9-4cc302de0b81, tlp:white, atributo url |
| MISP-0567 | url | alerta | limpio | 10 | MISP CIRCL, evento 59f0496f-bf44-4c69-826a-4aaa950d210f, tlp:white, atributo url |
| MISP-0568 | url | alerta | alerta | 25 | MISP CIRCL, evento 5832c7f9-9148-4e20-8122-4f19950d210f, tlp:white, atributo url |
| MISP-0569 | url | alerta | limpio | 10 | MISP CIRCL, evento 55db9387-6a70-4fdd-8fee-6e76950d210b, tlp:white, atributo url |
| MISP-0570 | url | alerta | limpio | 10 | MISP CIRCL, evento 57dab16c-f32c-4634-b9f1-1b70950d210f, tlp:white, atributo url |
| MISP-0571 | url | alerta | alerta | 35 | MISP CIRCL, evento 56f93f55-e6d0-45c9-8109-74ad02de0b81, tlp:white, atributo url |
| MISP-0572 | url | alerta | alerta | 39 | MISP CIRCL, evento 594a858a-7bc0-48be-b2b3-2352950d210f, tlp:white, atributo url |
| MISP-0573 | url | alerta | alerta | 35 | MISP CIRCL, evento 56d68f5a-adc8-4d6b-a688-5e5d950d210f, tlp:white, atributo url |
| MISP-0574 | url | alerta | alerta | 39 | MISP CIRCL, evento 5c9b46dc-f354-4e45-b44a-4966950d210f, tlp:white, atributo url |
| MISP-0575 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c067b5-4cf0-480d-9409-496d950d210f, tlp:white, atributo url |
| MISP-0576 | url | alerta | limpio | 10 | MISP CIRCL, evento 5847c9b1-9114-4e0c-afe8-d9c6950d210f, tlp:white, atributo url |
| MISP-0577 | url | alerta | limpio | 0 | MISP CIRCL, evento 5b671098-3024-42db-b972-42ae02de0b81, tlp:white, atributo url |
| MISP-0578 | url | alerta | limpio | 10 | MISP CIRCL, evento 5d108ff9-9c70-4fbe-932d-acd8950d210f, tlp:white, atributo url |
| MISP-0579 | url | alerta | limpio | 10 | MISP CIRCL, evento 5dfce305-c520-4a71-9094-47c702de0b81, tlp:white, atributo url |
| MISP-0580 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b0438ad-6d20-4a53-9a8b-2c1c0acd0835, tlp:white, atributo url |
| MISP-0581 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ee6d8c-0650-4c8a-9dfa-4f31950d210f, tlp:white, atributo url |
| MISP-0582 | url | alerta | alerta | 33 | MISP CIRCL, evento 5c9a14a9-fdb0-4cc9-bd13-4cbf950d210f, tlp:white, atributo url |
| MISP-0583 | url | alerta | limpio | 0 | MISP CIRCL, evento c65578dd-3d7d-4a1a-bc30-7d12af38a59a, tlp:white, atributo url |
| MISP-0584 | url | alerta | limpio | 10 | MISP CIRCL, evento e7ba6328-3c18-4578-a7c2-96a151170246, tlp:white, atributo url |
| MISP-0585 | url | alerta | limpio | 0 | MISP CIRCL, evento 558401d3-130c-44db-a49a-42fa950d210b, tlp:white, atributo url |
| MISP-0586 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a4c917d-b144-44cc-b046-4e53950d210f, tlp:white, atributo url |
| MISP-0587 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a04528f-44d8-40d0-bbcb-cd35950d210f, tlp:white, atributo url |
| MISP-0588 | url | alerta | limpio | 10 | MISP CIRCL, evento 5ccadba6-6454-41dc-9a92-4fce950d210f, tlp:white, atributo url |
| MISP-0589 | url | alerta | alerta | 35 | MISP CIRCL, evento 5b337e5f-4810-4cbe-bb0e-4b79950d210f, tlp:white, atributo url |
| MISP-0590 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d4b6f8-75b0-4cc8-9872-43de950d210f, tlp:white, atributo url |
| MISP-0591 | url | alerta | limpio | 10 | MISP CIRCL, evento 578cde89-5064-4b29-96c5-45e6950d210f, tlp:white, atributo url |
| MISP-0592 | url | alerta | limpio | 0 | MISP CIRCL, evento 5cccb246-0da0-4c93-a463-61fe0a016219, tlp:white, atributo url |
| MISP-0593 | url | alerta | alerta | 40 | MISP CIRCL, evento 5c38eb9d-a470-4466-8aa5-461802de0b81, tlp:white, atributo url |
| MISP-0594 | url | alerta | limpio | 10 | MISP CIRCL, evento 5d24b8a7-5294-4ff6-8613-211f950d210f, tlp:white, atributo url |
| MISP-0595 | url | alerta | limpio | 10 | MISP CIRCL, evento 59a97b21-a924-4836-a5d8-4a86950d210f, tlp:white, atributo url |
| MISP-0596 | url | alerta | alerta | 35 | MISP CIRCL, evento 5edf24d5-6b5c-4e65-bc89-426e950d210f, tlp:white, atributo url |
| MISP-0597 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d5e1fe-30f4-48ee-8b75-dabd950d210f, tlp:white, atributo url |
| MISP-0598 | url | alerta | limpio | 10 | MISP CIRCL, evento 5900a0d3-4c08-4f82-a9ae-2c2f950d210f, tlp:white, atributo url |
| MISP-0599 | url | alerta | limpio | 10 | MISP CIRCL, evento 59cbb4ef-1310-4e85-8432-4879950d210f, tlp:white, atributo url |
| MISP-0600 | url | alerta | limpio | 10 | MISP CIRCL, evento 55c2797f-1cd0-4d5f-92b9-4f93950d210b, tlp:white, atributo url |
| MISP-0601 | url | alerta | limpio | 10 | MISP CIRCL, evento 58720d9e-8b54-40a9-9d80-42e7950d210f, tlp:white, atributo url |
| MISP-0602 | url | alerta | limpio | 10 | MISP CIRCL, evento 5734dc40-a4f0-45a6-a9e2-4494950d210f, tlp:white, atributo url |
| MISP-0603 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ce3d6e-1884-4055-a07a-7894950d210f, tlp:white, atributo url |
| MISP-0604 | url | alerta | alerta | 35 | MISP CIRCL, evento 5edf24d5-6b5c-4e65-bc89-426e950d210f, tlp:white, atributo url |
| MISP-0605 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a4c914e-c1b0-4d17-99d7-41c2950d210f, tlp:white, atributo url |
| MISP-0606 | url | alerta | alerta | 25 | MISP CIRCL, evento 5878acc1-7fdc-4ec3-9e09-47d4950d210f, tlp:white, atributo url |
| MISP-0607 | url | alerta | limpio | 10 | MISP CIRCL, evento 59f87123-2624-486b-92c9-4f14950d210f, tlp:white, atributo url |
| MISP-0608 | url | alerta | alerta | 60 | MISP CIRCL, evento 5bcdcd27-03e4-4118-9f82-46c3950d210f, tlp:white, atributo url |
| MISP-0609 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a3d03cd-08f0-41bf-89fd-4789950d210f, tlp:white, atributo url |
| MISP-0610 | url | alerta | alerta | 25 | MISP CIRCL, evento 57931fd5-3c78-4dab-b1e9-4cc302de0b81, tlp:white, atributo url |
| MISP-0611 | url | alerta | limpio | 10 | MISP CIRCL, evento 58030b52-b52c-41e7-93f6-43ae950d210f, tlp:white, atributo url |
| MISP-0612 | url | alerta | limpio | 10 | MISP CIRCL, evento 5d24b8a7-5294-4ff6-8613-211f950d210f, tlp:white, atributo url |
| MISP-0613 | url | alerta | alerta | 35 | MISP CIRCL, evento 570b9eee-6f60-41d4-bd1b-40d2950d210f, tlp:white, atributo url |
| MISP-0614 | url | alerta | limpio | 14 | MISP CIRCL, evento 5b0528d1-30e8-498f-8fda-4560950d210f, tlp:white, atributo url |
| MISP-0615 | url | alerta | limpio | 10 | MISP CIRCL, evento 57761f00-7058-4077-aa9a-4ab3950d210f, tlp:white, atributo url |
| MISP-0616 | url | alerta | limpio | 10 | MISP CIRCL, evento 5968d903-8e18-438e-8d33-4792950d210f, tlp:white, atributo url |
| MISP-0617 | url | alerta | limpio | 10 | MISP CIRCL, evento 57adad28-ac28-49f0-b8d5-7495950d210f, tlp:white, atributo url |
| MISP-0618 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a3b6be0-1924-4671-8829-d895950d210f, tlp:white, atributo url |
| MISP-0619 | url | alerta | alerta | 35 | MISP CIRCL, evento 5b2ccc9d-6f68-4295-86f4-47fd950d210f, tlp:white, atributo url |
| MISP-0620 | url | alerta | limpio | 10 | MISP CIRCL, evento b7a486af-8b67-4f58-873b-0ae25fea43e9, tlp:white, atributo url |
| MISP-0621 | url | alerta | limpio | 0 | MISP CIRCL, evento 587e787d-c9f8-4132-9673-4d8402de0b81, tlp:white, atributo url |
| MISP-0622 | url | alerta | alerta | 35 | MISP CIRCL, evento 5968d8bc-9874-4fc2-ab64-4d7c950d210f, tlp:white, atributo url |
| MISP-0623 | url | alerta | alerta | 35 | MISP CIRCL, evento 5c6d21e5-bb60-47b7-b892-42e6950d2111, tlp:white, atributo url |
| MISP-0624 | url | alerta | limpio | 10 | MISP CIRCL, evento 57b320b4-4e08-44aa-89b9-428a950d210f, tlp:white, atributo url |
| MISP-0625 | url | alerta | limpio | 0 | MISP CIRCL, evento dfd47825-5536-4360-833f-b72868ce8a2a, tlp:clear, atributo url |
| MISP-0626 | url | alerta | alerta | 35 | MISP CIRCL, evento 59100c44-ea98-4024-ab76-485e950d210f, tlp:white, atributo url |
| MISP-0627 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d68cfe-723c-4b5e-b737-fbfd02de0b81, tlp:white, atributo url |
| MISP-0628 | url | alerta | limpio | 10 | MISP CIRCL, evento 57a88345-5254-4c97-954d-4ff8950d210f, tlp:white, atributo url |
| MISP-0629 | url | alerta | limpio | 10 | MISP CIRCL, evento 593e830b-a7e0-481c-b1a1-4390950d210f, tlp:white, atributo url |
| MISP-0630 | url | alerta | limpio | 10 | MISP CIRCL, evento 5c687cb3-08c4-46d3-9981-093702de0b81, tlp:white, atributo url |
| MISP-0631 | url | alerta | limpio | 10 | MISP CIRCL, evento 57cfd99f-ad68-4ebf-802f-06cc950d210f, tlp:white, atributo url |
| MISP-0632 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c439ed9-0028-4c97-b3a2-4cea02de0b81, tlp:white, atributo url |
| MISP-0633 | url | alerta | limpio | 10 | MISP CIRCL, evento 57b320b4-4e08-44aa-89b9-428a950d210f, tlp:white, atributo url |
| MISP-0634 | url | alerta | limpio | 10 | MISP CIRCL, evento 59db5cbe-a944-425b-b60a-473b950d210f, tlp:white, atributo url |
| MISP-0635 | url | alerta | limpio | 10 | MISP CIRCL, evento 599aa9ab-dd20-4ae1-a3fa-41b5950d210f, tlp:white, atributo url |
| MISP-0636 | url | alerta | limpio | 10 | MISP CIRCL, evento 5c687cb3-08c4-46d3-9981-093702de0b81, tlp:white, atributo url |
| MISP-0637 | url | alerta | alerta | 35 | MISP CIRCL, evento 58ed2c42-04f0-44b7-baa4-9f1f02de0b81, tlp:white, atributo url |
| MISP-0638 | url | alerta | alerta | 35 | MISP CIRCL, evento 5526b0e5-e2a4-45cd-abee-a5f5950d210b, tlp:white, atributo url |
| MISP-0639 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ce3d6e-1884-4055-a07a-7894950d210f, tlp:white, atributo url |
| MISP-0640 | url | alerta | limpio | 10 | MISP CIRCL, evento 5720bf21-9d4c-40b2-9088-45e6950d210f, tlp:white, atributo url |
| MISP-0641 | url | alerta | limpio | 10 | MISP CIRCL, evento 58720d9e-8b54-40a9-9d80-42e7950d210f, tlp:white, atributo url |
| MISP-0642 | url | alerta | alerta | 35 | MISP CIRCL, evento 59cd5875-aac8-4787-9757-46fa02de0b81, tlp:white, atributo url |
| MISP-0643 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a044fae-c0b0-45d4-8f7e-75a9950d210f, tlp:white, atributo url |
| MISP-0644 | url | alerta | limpio | 10 | MISP CIRCL, evento 59dc90da-d970-4168-901d-45c3950d210f, tlp:white, atributo url |
| MISP-0645 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c812baa-d614-4f99-88e0-426d950d210f, tlp:white, atributo url |
| MISP-0646 | url | alerta | limpio | 10 | MISP CIRCL, evento 57cfd99f-ad68-4ebf-802f-06cc950d210f, tlp:white, atributo url |
| MISP-0647 | url | alerta | alerta | 35 | MISP CIRCL, evento 5846b21a-e1b8-473c-b82d-456c950d210f, tlp:white, atributo url |
| MISP-0648 | url | alerta | limpio | 10 | MISP CIRCL, evento 59e72f27-d8a8-4d67-988f-4a72950d210f, tlp:white, atributo url |
| MISP-0649 | url | alerta | alerta | 35 | MISP CIRCL, evento 5791cf23-9e10-4537-9f59-4c55950d210f, tlp:white, atributo url |
| MISP-0650 | url | alerta | limpio | 10 | MISP CIRCL, evento 59cbb4ef-1310-4e85-8432-4879950d210f, tlp:white, atributo url |
| MISP-0651 | url | alerta | alerta | 35 | MISP CIRCL, evento 5cea4d65-d448-4e7c-af4a-4fe3950d210f, tlp:white, atributo url |
| MISP-0652 | url | alerta | limpio | 0 | MISP CIRCL, evento e82f98b7-0734-44f9-99c4-1ac38805dbad, tlp:white, atributo url |
| MISP-0653 | url | alerta | alerta | 35 | MISP CIRCL, evento 5a214d9a-ed50-4a33-8812-491a950d210f, tlp:white, atributo url |
| MISP-0654 | url | alerta | alerta | 35 | MISP CIRCL, evento 5e27f3d8-e238-4290-8b2c-422e950d210f, tlp:white, atributo url |
| MISP-0655 | url | alerta | alerta | 35 | MISP CIRCL, evento 56313c70-0d5c-43d9-9e27-47c6950d210b, tlp:white, atributo url |
| MISP-0656 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a281dc1-16c4-4fb7-a779-4c8d950d210f, tlp:white, atributo url |
| MISP-0657 | url | alerta | alerta | 35 | MISP CIRCL, evento 5739b34f-01ac-4e80-a403-4a1502de0b81, tlp:white, atributo url |
| MISP-0658 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e12e66-f01c-41be-afea-4d9a950d210f, tlp:white, atributo url |
| MISP-0659 | url | alerta | alerta | 25 | MISP CIRCL, evento 58975d16-ec0c-4d21-88bd-41eb02de0b81, tlp:white, atributo url |
| MISP-0660 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b597959-6310-43e8-80b2-4d30950d210f, tlp:white, atributo url |
| MISP-0661 | url | alerta | alerta | 35 | MISP CIRCL, evento 5b07b46a-bc20-4e71-8a39-4aa0950d210f, tlp:white, atributo url |
| MISP-0662 | url | alerta | limpio | 0 | MISP CIRCL, evento 58a8e2b1-1010-47bc-ad21-b98e0288426a, tlp:white, atributo url |
| MISP-0663 | url | alerta | limpio | 10 | MISP CIRCL, evento 59cb4da3-c614-4e43-a0aa-4989950d210f, tlp:white, atributo url |
| MISP-0664 | url | alerta | limpio | 0 | MISP CIRCL, evento c65578dd-3d7d-4a1a-bc30-7d12af38a59a, tlp:white, atributo url |
| MISP-0665 | url | alerta | alerta | 35 | MISP CIRCL, evento 5b58330e-b924-4828-b3a5-4986950d210f, tlp:white, atributo url |
| MISP-0666 | url | alerta | alerta | 25 | MISP CIRCL, evento 56e029d7-6afc-4654-a6a7-40bb950d210f, tlp:white, atributo url |
| MISP-0667 | url | alerta | limpio | 0 | MISP CIRCL, evento 5a3bcbe0-3d70-427d-8744-4bdb950d210f, tlp:white, atributo url |
| MISP-0668 | url | alerta | limpio | 10 | MISP CIRCL, evento 59a01f7a-9914-4a66-99b9-db8f950d210f, tlp:white, atributo url |
| MISP-0669 | url | alerta | limpio | 0 | MISP CIRCL, evento 58d90481-e090-4900-96f4-600b950d210f, tlp:white, atributo url |
| MISP-0670 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c6cb1f-5d40-49cc-a24a-4cb2950d210f, tlp:white, atributo url |
| MISP-0671 | url | alerta | alerta | 35 | MISP CIRCL, evento 5af412ea-4254-4668-b1ea-44bc950d210f, tlp:white, atributo url |
| MISP-0672 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c439ed9-0028-4c97-b3a2-4cea02de0b81, tlp:white, atributo url |
| MISP-0673 | url | alerta | limpio | 10 | MISP CIRCL, evento 58dcfe62-ed84-4e5e-b293-4991950d210f, tlp:white, atributo url |
| MISP-0674 | url | alerta | limpio | 10 | MISP CIRCL, evento 57cd8beb-79e4-4497-931f-4249950d210f, tlp:white, atributo url |
| MISP-0675 | url | alerta | alerta | 35 | MISP CIRCL, evento 57557d45-1590-4513-925d-4516950d210f, tlp:white, atributo url |
| MISP-0676 | url | alerta | limpio | 10 | MISP CIRCL, evento 5c00e9b7-50ac-4aa7-b893-4a63950d210f, tlp:white, atributo url |
| MISP-0677 | url | alerta | limpio | 10 | MISP CIRCL, evento 59245845-a0f8-4198-af28-3ddc950d210f, tlp:white, atributo url |
| MISP-0678 | url | alerta | limpio | 10 | MISP CIRCL, evento 56d68f5a-adc8-4d6b-a688-5e5d950d210f, tlp:white, atributo url |
| MISP-0679 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a26b88f-ba04-46a5-9f52-48ed950d210f, tlp:white, atributo url |
| MISP-0680 | url | alerta | limpio | 10 | MISP CIRCL, evento 59db9d5b-e49c-455a-8a95-409c950d210f, tlp:white, atributo url |
| MISP-0681 | url | alerta | alerta | 60 | MISP CIRCL, evento 5e5709a4-8850-453e-9f11-275a0a0a020f, tlp:white, atributo url |
| MISP-0682 | url | alerta | limpio | 10 | MISP CIRCL, evento 59dc90da-d970-4168-901d-45c3950d210f, tlp:white, atributo url |
| MISP-0683 | url | alerta | alerta | 35 | MISP CIRCL, evento 594e5f0a-da78-4d3c-b9d4-4f8502de0b81, tlp:white, atributo url |
| MISP-0684 | url | alerta | alerta | 29 | MISP CIRCL, evento 594a858a-7bc0-48be-b2b3-2352950d210f, tlp:white, atributo url |
| MISP-0685 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d341f4-3ef0-4520-84dc-499c950d210f, tlp:white, atributo url |
| MISP-0686 | url | alerta | limpio | 10 | MISP CIRCL, evento 59c28f3a-fb10-480b-92df-4d79950d210f, tlp:white, atributo url |
| MISP-0687 | url | alerta | limpio | 0 | MISP CIRCL, evento 5aa23875-d0dc-49d6-82a6-d309950d210f, tlp:white, atributo url |
| MISP-0688 | url | alerta | alerta | 35 | MISP CIRCL, evento 59cd5875-aac8-4787-9757-46fa02de0b81, tlp:white, atributo url |
| MISP-0689 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a26b608-7e48-48c1-bf61-43a3950d210f, tlp:white, atributo url |
| MISP-0690 | url | alerta | alerta | 28 | MISP CIRCL, evento 58d39c29-8244-4fcf-a48b-40db950d210f, tlp:white, atributo url |
| MISP-0691 | url | alerta | limpio | 10 | MISP CIRCL, evento 58030b52-b52c-41e7-93f6-43ae950d210f, tlp:white, atributo url |
| MISP-0692 | url | alerta | limpio | 10 | MISP CIRCL, evento 5cf90c6c-b2f8-4cd0-afbc-49c7950d210f, tlp:white, atributo url |
| MISP-0693 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a044feb-cda0-4844-b5f0-2214950d210f, tlp:white, atributo url |
| MISP-0694 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d6b9d9-5b3c-4d03-b7a7-4ed2950d210f, tlp:white, atributo url |
| MISP-0695 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ceb5e1-bd08-4fbb-9967-4b68950d210f, tlp:white, atributo url |
| MISP-0696 | url | alerta | limpio | 10 | MISP CIRCL, evento 5acdb4d0-b534-4713-9612-4a1d950d210f, tlp:white, atributo url |
| MISP-0697 | url | alerta | alerta | 35 | MISP CIRCL, evento 58ed2c42-04f0-44b7-baa4-9f1f02de0b81, tlp:white, atributo url |
| MISP-0698 | url | alerta | alerta | 60 | MISP CIRCL, evento 1b2b6e15-3655-4648-afcb-c93214187736, tlp:white, atributo url |
| MISP-0699 | url | alerta | alerta | 35 | MISP CIRCL, evento 5cf22f74-759c-4744-90eb-4300950d210f, tlp:white, atributo url |
| MISP-0700 | url | alerta | alerta | 35 | MISP CIRCL, evento 5b07b46a-bc20-4e71-8a39-4aa0950d210f, tlp:white, atributo url |
| MISP-0701 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a4c911b-1954-4fe4-bb40-496a950d210f, tlp:white, atributo url |
| MISP-0702 | url | alerta | limpio | 14 | MISP CIRCL, evento 570cf5b5-18d4-474e-b41e-41f1950d210f, tlp:white, atributo url |
| MISP-0703 | url | alerta | alerta | 35 | MISP CIRCL, evento 5898af07-fb0c-4135-b908-491b950d210f, tlp:white, atributo url |
| MISP-0704 | url | alerta | alerta | 35 | MISP CIRCL, evento 5ce8f7f8-8584-40c3-b33b-4660950d210f, tlp:white, atributo url |
| MISP-0705 | url | alerta | limpio | 10 | MISP CIRCL, evento 57a88345-5254-4c97-954d-4ff8950d210f, tlp:white, atributo url |
| MISP-0706 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b671098-3024-42db-b972-42ae02de0b81, tlp:white, atributo url |
| MISP-0707 | url | alerta | limpio | 0 | MISP CIRCL, evento 5a2cec1b-7f7c-4e23-bd7f-40be02de0b81, tlp:white, atributo url |
| MISP-0708 | url | alerta | alerta | 35 | MISP CIRCL, evento 577375a9-9ab8-4163-84ab-a395950d210f, tlp:white, atributo url |
| MISP-0709 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a67a79f-7884-46c7-ad56-49ba950d210f, tlp:white, atributo url |
| MISP-0710 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c4cb9a7-0454-42eb-8f63-383368f8e8cf, tlp:white, atributo url |
| MISP-0711 | url | alerta | alerta | 39 | MISP CIRCL, evento 589a2465-af44-4854-8eea-468d950d210f, tlp:white, atributo url |
| MISP-0712 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d91b04-fabc-46fe-8d05-441d950d210f, tlp:white, atributo url |
| MISP-0713 | url | alerta | limpio | 10 | MISP CIRCL, evento 5703b3c1-e6a4-421a-a394-440f950d210f, tlp:white, atributo url |
| MISP-0714 | url | alerta | limpio | 14 | MISP CIRCL, evento 5743f37c-c11c-426d-843b-4d83950d210f, tlp:white, atributo url |
| MISP-0715 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a05d1d7-5710-44c0-869f-4a52950d210f, tlp:white, atributo url |
| MISP-0716 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a26b88f-ba04-46a5-9f52-48ed950d210f, tlp:white, atributo url |
| MISP-0717 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c821ca-f2ac-43e7-a2e4-4470950d210f, tlp:white, atributo url |
| MISP-0718 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ddbb11-bf70-497d-8f9f-096f950d210f, tlp:white, atributo url |
| MISP-0719 | url | alerta | limpio | 10 | MISP CIRCL, evento 588df693-0480-41bd-b8fd-4e9302de0b81, tlp:white, atributo url |
| MISP-0720 | url | alerta | limpio | 10 | MISP CIRCL, evento 577a5b2f-5a3c-4565-b847-40e6950d210f, tlp:white, atributo url |
| MISP-0721 | url | alerta | alerta | 60 | MISP CIRCL, evento 58996c01-5948-4776-bc9f-4216950d210f, tlp:white, atributo url |
| MISP-0722 | url | alerta | alerta | 35 | MISP CIRCL, evento 591d569d-3c2c-42fa-a2fb-c518950d210f, tlp:white, atributo url |
| MISP-0723 | url | alerta | alerta | 25 | MISP CIRCL, evento 57cfb3b1-dc58-4960-8b55-42fc950d210f, tlp:white, atributo url |
| MISP-0724 | url | alerta | alerta | 35 | MISP CIRCL, evento 5a69fdaf-0350-429a-b961-062f02de0b81, tlp:white, atributo url |
| MISP-0725 | url | alerta | alerta | 25 | MISP CIRCL, evento 57cd5a06-59e0-44a8-9200-3306950d210f, tlp:white, atributo url |
| MISP-0726 | url | alerta | limpio | 10 | MISP CIRCL, evento 59f07791-b430-4a85-97c8-452d950d210f, tlp:white, atributo url |
| MISP-0727 | url | alerta | alerta | 35 | MISP CIRCL, evento 59e9ec59-a888-48e4-afb4-441602de0b81, tlp:white, atributo url |
| MISP-0728 | url | alerta | limpio | 10 | MISP CIRCL, evento 5cbd7391-72f0-4905-a438-428102de0b81, tlp:white, atributo url |
| MISP-0729 | url | alerta | limpio | 10 | MISP CIRCL, evento 574c3d9c-41dc-4af6-b99d-1d31950d210f, tlp:white, atributo url |
| MISP-0730 | url | alerta | alerta | 25 | MISP CIRCL, evento 58996c01-5948-4776-bc9f-4216950d210f, tlp:white, atributo url |
| MISP-0731 | url | alerta | limpio | 10 | MISP CIRCL, evento 574c3d9c-41dc-4af6-b99d-1d31950d210f, tlp:white, atributo url |
| MISP-0732 | url | alerta | limpio | 10 | MISP CIRCL, evento 5cd2770d-27fc-4e41-8bfe-476e950d210f, tlp:white, atributo url |
| MISP-0733 | url | alerta | alerta | 35 | MISP CIRCL, evento 5898af07-fb0c-4135-b908-491b950d210f, tlp:white, atributo url |
| MISP-0734 | url | alerta | limpio | 10 | MISP CIRCL, evento 581fadbd-7acc-4907-9133-4380950d210f, tlp:white, atributo url |
| MISP-0735 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ceb0ac-a22c-4bdd-835b-4404950d210f, tlp:white, atributo url |
| MISP-0736 | url | alerta | alerta | 35 | MISP CIRCL, evento 577375a9-9ab8-4163-84ab-a395950d210f, tlp:white, atributo url |
| MISP-0737 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ad30ab-de10-4514-ae4d-cf66950d210f, tlp:white, atributo url |
| MISP-0738 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ee18f8-a0c4-433a-b4fa-4e72950d210f, tlp:white, atributo url |
| MISP-0739 | url | alerta | limpio | 10 | MISP CIRCL, evento 56df115b-5030-4328-a9ee-4484950d210f, tlp:white, atributo url |
| MISP-0740 | url | alerta | limpio | 10 | MISP CIRCL, evento 56eac220-9900-4d35-bb22-461b950d210f, tlp:white, atributo url |
| MISP-0741 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b115d30-5fe8-4016-a4d5-5fb80acd0835, tlp:white, atributo url |
| MISP-0742 | url | alerta | limpio | 10 | MISP CIRCL, evento 59245845-a0f8-4198-af28-3ddc950d210f, tlp:white, atributo url |
| MISP-0743 | url | alerta | limpio | 10 | MISP CIRCL, evento 59e87459-58e8-486d-98ab-432c950d210f, tlp:white, atributo url |
| MISP-0744 | url | alerta | limpio | 10 | MISP CIRCL, evento 5898d6f2-7bd4-4dca-8f4a-4c6cfe92b726, tlp:white, atributo url |
| MISP-0745 | url | alerta | limpio | 10 | MISP CIRCL, evento 58413594-c004-4860-8e70-46b9950d210f, tlp:white, atributo url |
| MISP-0746 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a3d03cd-08f0-41bf-89fd-4789950d210f, tlp:white, atributo url |
| MISP-0747 | url | alerta | limpio | 0 | MISP CIRCL, evento 5da8181a-37f4-4da7-b1bb-4c54950d210f, tlp:white, atributo url |
| MISP-0748 | url | alerta | limpio | 10 | MISP CIRCL, evento 59f0496f-bf44-4c69-826a-4aaa950d210f, tlp:white, atributo url |
| MISP-0749 | url | alerta | limpio | 10 | MISP CIRCL, evento 5acdb4d0-b534-4713-9612-4a1d950d210f, tlp:white, atributo url |
| MISP-0750 | url | alerta | limpio | 18 | MISP CIRCL, evento 5a37ccac-13e4-4703-9487-4070950d210f, tlp:white, atributo url |
| MISP-0751 | url | alerta | limpio | 10 | MISP CIRCL, evento 59663a31-f174-44a6-adb7-4339950d210f, tlp:white, atributo url |
| MISP-0752 | url | alerta | alerta | 35 | MISP CIRCL, evento 59282239-845c-495d-b3db-4ebb950d210f, tlp:white, atributo url |
| MISP-0753 | url | alerta | limpio | 10 | MISP CIRCL, evento 577bcda2-5e64-43a9-9b1c-4609950d210f, tlp:white, atributo url |
| MISP-0754 | url | alerta | limpio | 10 | MISP CIRCL, evento 5734dc40-a4f0-45a6-a9e2-4494950d210f, tlp:white, atributo url |
| MISP-0755 | url | alerta | limpio | 10 | MISP CIRCL, evento 58413594-c004-4860-8e70-46b9950d210f, tlp:white, atributo url |
| MISP-0756 | url | alerta | alerta | 60 | MISP CIRCL, evento 5cd2e198-65ac-4a34-9499-4d17950d210f, tlp:white, atributo url |
| MISP-0757 | url | alerta | limpio | 4 | MISP CIRCL, evento 5b9663f7-91d0-4bcb-ad23-4637950d210f, tlp:white, atributo url |
| MISP-0758 | url | alerta | limpio | 0 | MISP CIRCL, evento 577e3339-2418-48f2-ade0-034eac1064c3, tlp:white, atributo url |
| MISP-0759 | url | alerta | alerta | 35 | MISP CIRCL, evento 5aaa8a97-0cac-48bd-877a-41b5950d210f, tlp:white, atributo url |
| MISP-0760 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ceb5e1-bd08-4fbb-9967-4b68950d210f, tlp:white, atributo url |
| MISP-0761 | url | alerta | limpio | 10 | MISP CIRCL, evento f6098894-bbc6-4ee8-adbb-fc99b4c86f04, tlp:clear, atributo url |
| MISP-0762 | url | alerta | alerta | 35 | MISP CIRCL, evento 5a214d9a-ed50-4a33-8812-491a950d210f, tlp:white, atributo url |
| MISP-0763 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a26b608-7e48-48c1-bf61-43a3950d210f, tlp:white, atributo url |
| MISP-0764 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ee18f8-a0c4-433a-b4fa-4e72950d210f, tlp:white, atributo url |
| MISP-0765 | url | alerta | alerta | 35 | MISP CIRCL, evento 56e17b23-c61c-42e8-9f33-463e950d210f, tlp:white, atributo url |
| MISP-0766 | url | alerta | limpio | 15 | MISP CIRCL, evento 5af9eb11-bba8-46ab-acc0-b75e0acd0835, tlp:white, atributo url |
| MISP-0767 | url | alerta | limpio | 10 | MISP CIRCL, evento 59a97b21-a924-4836-a5d8-4a86950d210f, tlp:white, atributo url |
| MISP-0768 | url | alerta | limpio | 10 | MISP CIRCL, evento 57761f00-7058-4077-aa9a-4ab3950d210f, tlp:white, atributo url |
| MISP-0769 | url | alerta | limpio | 0 | MISP CIRCL, evento 5e38d6d4-7d88-40ab-8313-4db80a0a020f, tlp:white, atributo url |
| MISP-0770 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e27748-1864-476a-9c1c-4d10950d210f, tlp:white, atributo url |
| MISP-0771 | url | alerta | limpio | 10 | MISP CIRCL, evento 57d9227b-d318-4c5a-9045-4fc3950d210f, tlp:white, atributo url |
| MISP-0772 | url | alerta | limpio | 0 | MISP CIRCL, evento 5a1e6e1d-4cc0-4ce6-aeba-7e44950d210f, tlp:white, atributo url |
| MISP-0773 | url | alerta | limpio | 0 | MISP CIRCL, evento 5bfc6891-b838-44fe-bc17-16b702de0b81, tlp:white, atributo url |
| MISP-0774 | url | alerta | alerta | 35 | MISP CIRCL, evento 57174526-23d8-4895-8c08-4ed1950d210f, tlp:white, atributo url |
| MISP-0775 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e2d5fc-4238-4b3a-9d7b-4539950d210f, tlp:white, atributo url |
| MISP-0776 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d771e1-db74-4d94-97d4-d899950d210f, tlp:white, atributo url |
| MISP-0777 | url | alerta | alerta | 35 | MISP CIRCL, evento 5b9123c0-1480-4e09-877e-4783950d210f, tlp:white, atributo url |
| MISP-0778 | url | alerta | limpio | 10 | MISP CIRCL, evento 58e743e1-3008-4198-a310-4c82950d210f, tlp:white, atributo url |
| MISP-0779 | url | alerta | alerta | 35 | MISP CIRCL, evento 5c463bd0-63bc-41f1-91dc-622168f8e8cf, tlp:white, atributo url |
| MISP-0780 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a05d1d7-5710-44c0-869f-4a52950d210f, tlp:white, atributo url |
| MISP-0781 | url | alerta | alerta | 35 | MISP CIRCL, evento 56e27748-1864-476a-9c1c-4d10950d210f, tlp:white, atributo url |
| MISP-0782 | url | alerta | limpio | 10 | MISP CIRCL, evento 59f87123-2624-486b-92c9-4f14950d210f, tlp:white, atributo url |
| MISP-0783 | url | alerta | alerta | 25 | MISP CIRCL, evento 57ceb43f-b180-449b-a0d6-4afe950d210f, tlp:white, atributo url |
| MISP-0784 | url | alerta | limpio | 10 | MISP CIRCL, evento 59db9d5b-e49c-455a-8a95-409c950d210f, tlp:white, atributo url |
| MISP-0785 | url | alerta | alerta | 35 | MISP CIRCL, evento 5c1def50-7570-4012-bbe0-46e202de0b81, tlp:white, atributo url |
| MISP-0786 | url | alerta | limpio | 10 | MISP CIRCL, evento 59245883-c54c-4072-b07f-6a00950d210f, tlp:white, atributo url |
| MISP-0787 | url | alerta | limpio | 10 | MISP CIRCL, evento 5aec0f0f-7fe0-4e42-8f64-44e5950d210f, tlp:white, atributo url |
| MISP-0788 | url | alerta | limpio | 0 | MISP CIRCL, evento 591d952f-ff4c-4fae-92dd-4a9e950d210f, tlp:white, atributo url |
| MISP-0789 | url | alerta | limpio | 0 | MISP CIRCL, evento 577e3339-2418-48f2-ade0-034eac1064c3, tlp:white, atributo url |
| MISP-0790 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ddbb11-bf70-497d-8f9f-096f950d210f, tlp:white, atributo url |
| MISP-0791 | url | alerta | alerta | 35 | MISP CIRCL, evento 59dce1ec-b998-42ad-ba4f-48a4950d210f, tlp:white, atributo url |
| MISP-0792 | url | alerta | alerta | 25 | MISP CIRCL, evento 580dc270-81d8-49fa-91cd-417d950d210f, tlp:white, atributo url |
| MISP-0793 | url | alerta | limpio | 10 | MISP CIRCL, evento 59a01f7a-9914-4a66-99b9-db8f950d210f, tlp:white, atributo url |
| MISP-0794 | url | alerta | limpio | 10 | MISP CIRCL, evento 591d569d-3c2c-42fa-a2fb-c518950d210f, tlp:white, atributo url |
| MISP-0795 | url | alerta | limpio | 10 | MISP CIRCL, evento 57cfb3b1-dc58-4960-8b55-42fc950d210f, tlp:white, atributo url |
| MISP-0796 | url | alerta | alerta | 35 | MISP CIRCL, evento 5784f9df-02ac-4e17-92bc-7e4502de0b81, tlp:white, atributo url |
| MISP-0797 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a04528f-44d8-40d0-bbcb-cd35950d210f, tlp:white, atributo url |
| MISP-0798 | url | alerta | limpio | 15 | MISP CIRCL, evento 91a106b2-5ae3-4433-a885-fe3023adb768, tlp:white, atributo url |
| MISP-0799 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a0f0fb1-0b54-4ace-bb7b-429f950d210f, tlp:white, atributo url |
| MISP-0800 | url | alerta | alerta | 35 | MISP CIRCL, evento 2e7a515f-c380-4915-a505-9568ccc00d22, tlp:white, atributo url |
| MISP-0801 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e95df6-ed08-469a-9a5d-4fc6950d210f, tlp:white, atributo url |
| MISP-0802 | url | alerta | limpio | 10 | MISP CIRCL, evento 58473b79-10e4-4931-a187-472a950d210f, tlp:white, atributo url |
| MISP-0803 | url | alerta | limpio | 10 | MISP CIRCL, evento 57608399-aa20-4d2c-b03d-4a69950d210f, tlp:white, atributo url |
| MISP-0804 | url | alerta | limpio | 10 | MISP CIRCL, evento 589b1a8a-1e10-4e76-860a-4cba950d210f, tlp:white, atributo url |
| MISP-0805 | url | alerta | alerta | 35 | MISP CIRCL, evento 5a015fbc-3218-4ec8-a4e5-4622950d210f, tlp:white, atributo url |
| MISP-0806 | url | alerta | limpio | 10 | MISP CIRCL, evento 59b2af44-f68c-41ab-869e-7f0b950d210f, tlp:white, atributo url |
| MISP-0807 | url | alerta | alerta | 25 | MISP CIRCL, evento 5788c19e-ee40-43b8-9160-47da950d210f, tlp:white, atributo url |
| MISP-0808 | url | alerta | alerta | 35 | MISP CIRCL, evento 5d2cae34-7564-4049-b9c4-4ae902de0b81, tlp:white, atributo url |
| MISP-0809 | url | alerta | alerta | 35 | MISP CIRCL, evento 5894bd56-d458-489f-a692-41d102de0b81, tlp:white, atributo url |
| MISP-0810 | url | alerta | limpio | 10 | MISP CIRCL, evento 5746bc01-151c-4f41-a957-4b5b950d210f, tlp:white, atributo url |
| MISP-0811 | url | alerta | limpio | 10 | MISP CIRCL, evento 5aeffb23-79e0-4d58-acf9-4b28950d210f, tlp:white, atributo url |
| MISP-0812 | url | alerta | limpio | 10 | MISP CIRCL, evento 19b55cd3-2c7f-4bb5-805c-308b412958b0, tlp:white, atributo url |
| MISP-0813 | url | alerta | alerta | 35 | MISP CIRCL, evento 5cac8884-5a80-4a5b-b3f9-ada3950d210f, tlp:white, atributo url |
| MISP-0814 | url | alerta | alerta | 35 | MISP CIRCL, evento 59245883-c54c-4072-b07f-6a00950d210f, tlp:white, atributo url |
| MISP-0815 | url | alerta | limpio | 0 | MISP CIRCL, evento 5a3bc375-9994-4da9-81c8-4ae4950d210f, tlp:white, atributo url |
| MISP-0816 | url | alerta | alerta | 35 | MISP CIRCL, evento 59100c44-ea98-4024-ab76-485e950d210f, tlp:white, atributo url |
| MISP-0817 | url | alerta | limpio | 10 | MISP CIRCL, evento 5bbdead0-f228-48bf-8442-4f26950d210f, tlp:white, atributo url |
| MISP-0818 | url | alerta | alerta | 35 | MISP CIRCL, evento 56e17b23-c61c-42e8-9f33-463e950d210f, tlp:white, atributo url |
| MISP-0819 | url | alerta | alerta | 25 | MISP CIRCL, evento 42e5a5d8-59d6-4075-9c9d-2d334b9d74e1, tlp:white, atributo url |
| MISP-0820 | url | alerta | limpio | 10 | MISP CIRCL, evento 57b5adc4-9f48-4cb4-9a0b-4471950d210f, tlp:white, atributo url |
| MISP-0821 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a281dc1-16c4-4fb7-a779-4c8d950d210f, tlp:white, atributo url |
| MISP-0822 | url | alerta | alerta | 35 | MISP CIRCL, evento 5773639a-f104-49a0-b26c-4228950d210f, tlp:white, atributo url |
| MISP-0823 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a0451b3-211c-45f2-ac24-403d950d210f, tlp:white, atributo url |
| MISP-0824 | url | alerta | limpio | 10 | MISP CIRCL, evento 582c134f-c358-455c-935e-4598950d210f, tlp:white, atributo url |
| MISP-0825 | url | alerta | limpio | 10 | MISP CIRCL, evento 5ce1619d-beec-42e3-93f5-4742950d210f, tlp:white, atributo url |
| MISP-0826 | url | alerta | alerta | 35 | MISP CIRCL, evento 560a3ca1-e110-476e-b730-4765950d210b, tlp:white, atributo url |
| MISP-0827 | url | alerta | limpio | 10 | MISP CIRCL, evento 59d68cfe-723c-4b5e-b737-fbfd02de0b81, tlp:white, atributo url |
| MISP-0828 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a0f0fb1-0b54-4ace-bb7b-429f950d210f, tlp:white, atributo url |
| MISP-0829 | url | alerta | limpio | 14 | MISP CIRCL, evento 59b7cbde-92e8-4e1d-bd1d-4049950d210f, tlp:white, atributo url |
| MISP-0830 | url | alerta | limpio | 10 | MISP CIRCL, evento 58473b79-10e4-4931-a187-472a950d210f, tlp:white, atributo url |
| MISP-0831 | url | alerta | limpio | 10 | MISP CIRCL, evento 5cac8884-5a80-4a5b-b3f9-ada3950d210f, tlp:white, atributo url |
| MISP-0832 | url | alerta | alerta | 50 | MISP CIRCL, evento 56f8e7c3-74b4-4789-9e6a-6f2302de0b81, tlp:white, atributo url |
| MISP-0833 | url | alerta | alerta | 35 | MISP CIRCL, evento 5784f9df-02ac-4e17-92bc-7e4502de0b81, tlp:white, atributo url |
| MISP-0834 | url | alerta | alerta | 35 | MISP CIRCL, evento 586ccbb7-3b08-4fdb-a034-4a8b950d210f, tlp:white, atributo url |
| MISP-0835 | url | alerta | alerta | 20 | MISP CIRCL, evento 5ab3841d-971c-47f8-9324-45d9950d210f, tlp:white, atributo url |
| MISP-0836 | url | alerta | limpio | 10 | MISP CIRCL, evento 58e3f451-6ff8-4bf1-8412-4e5a950d210f, tlp:white, atributo url |
| MISP-0837 | url | alerta | limpio | 0 | MISP CIRCL, evento 57bf5c07-6b40-428e-8f68-4a9a02de0b81, tlp:white, atributo url |
| MISP-0838 | url | alerta | limpio | 10 | MISP CIRCL, evento 58046227-00a0-47fb-a125-c025950d210f, tlp:white, atributo url |
| MISP-0839 | url | alerta | limpio | 10 | MISP CIRCL, evento 5cbd7391-72f0-4905-a438-428102de0b81, tlp:white, atributo url |
| MISP-0840 | url | alerta | limpio | 0 | MISP CIRCL, evento 58ab3fb6-6c3c-49e3-8294-b3f202de0b81, tlp:white, atributo url |
| MISP-0841 | url | alerta | limpio | 10 | MISP CIRCL, evento 5786466b-896c-41f4-a39d-46d1950d210f, tlp:white, atributo url |
| MISP-0842 | url | alerta | limpio | 0 | MISP CIRCL, evento 5a3bcbe0-3d70-427d-8744-4bdb950d210f, tlp:white, atributo url |
| MISP-0843 | url | alerta | alerta | 35 | MISP CIRCL, evento 56266091-a774-467e-b0f8-4d9c950d210b, tlp:white, atributo url |
| MISP-0844 | url | alerta | alerta | 35 | MISP CIRCL, evento 5916342f-3134-435f-9ce2-48e802de0b81, tlp:white, atributo url |
| MISP-0845 | url | alerta | limpio | 10 | MISP CIRCL, evento 5c066106-263c-4b85-9387-4d3f950d210f, tlp:white, atributo url |
| MISP-0846 | url | alerta | limpio | 10 | MISP CIRCL, evento 5832c7f9-9148-4e20-8122-4f19950d210f, tlp:white, atributo url |
| MISP-0847 | url | alerta | limpio | 10 | MISP CIRCL, evento 59f0462f-41d4-47b4-9e1b-4a07950d210f, tlp:white, atributo url |
| MISP-0848 | url | alerta | alerta | 25 | MISP CIRCL, evento 57153590-f73c-49fa-be4b-4737950d210f, tlp:white, atributo url |
| MISP-0849 | url | alerta | limpio | 10 | MISP CIRCL, evento 59a3bc82-f214-4bef-ab11-461b950d210f, tlp:white, atributo url |
| MISP-0850 | url | alerta | alerta | 60 | MISP CIRCL, evento 59e4c923-a6e0-4894-a6a8-994d950d210f, tlp:white, atributo url |
| MISP-0851 | url | alerta | limpio | 10 | MISP CIRCL, evento 582c134f-c358-455c-935e-4598950d210f, tlp:white, atributo url |
| MISP-0852 | url | alerta | limpio | 10 | MISP CIRCL, evento 587e787d-c9f8-4132-9673-4d8402de0b81, tlp:white, atributo url |
| MISP-0853 | url | alerta | alerta | 35 | MISP CIRCL, evento 5a339ef9-a768-4af7-88b3-7f21950d210f, tlp:white, atributo url |
| MISP-0854 | url | alerta | limpio | 10 | MISP CIRCL, evento 5aec0f0f-7fe0-4e42-8f64-44e5950d210f, tlp:white, atributo url |
| MISP-0855 | url | alerta | limpio | 10 | MISP CIRCL, evento 582aae88-202c-45ef-b8e9-4e61950d210f, tlp:white, atributo url |
| MISP-0856 | url | alerta | alerta | 35 | MISP CIRCL, evento 5773b18a-9710-4337-ae4c-4014950d210f, tlp:white, atributo url |
| MISP-0857 | url | alerta | alerta | 35 | MISP CIRCL, evento 59afedbe-12f4-4585-9048-4b8b950d210f, tlp:white, atributo url |
| MISP-0858 | url | alerta | alerta | 25 | MISP CIRCL, evento 5a54c404-ccfc-4fae-8f64-416c950d210f, tlp:white, atributo url |
| MISP-0859 | url | alerta | alerta | 35 | MISP CIRCL, evento 55dc3064-fb18-481a-b837-58f2950d210b, tlp:white, atributo url |
| MISP-0860 | url | alerta | alerta | 35 | MISP CIRCL, evento 56af4bee-eeb4-4145-b10f-4c7e950d210f, tlp:white, atributo url |
| MISP-0861 | url | alerta | alerta | 35 | MISP CIRCL, evento 5720a8c0-9064-4e32-b7ad-4f7e950d210f, tlp:white, atributo url |
| MISP-0862 | url | alerta | limpio | 10 | MISP CIRCL, evento 5773b18a-9710-4337-ae4c-4014950d210f, tlp:white, atributo url |
| MISP-0863 | url | alerta | alerta | 35 | MISP CIRCL, evento 56af4bee-eeb4-4145-b10f-4c7e950d210f, tlp:white, atributo url |
| MISP-0864 | url | alerta | limpio | 10 | MISP CIRCL, evento 57dff9a6-b4b0-4e79-9271-4a10950d210f, tlp:white, atributo url |
| MISP-0865 | url | alerta | alerta | 60 | MISP CIRCL, evento 5ce6aa86-9cd8-4302-9dc9-4a59950d210f, tlp:white, atributo url |
| MISP-0866 | url | alerta | limpio | 10 | MISP CIRCL, evento 5ccaeddb-dc84-4cc2-9f73-4a70950d210f, tlp:white, atributo url |
| MISP-0867 | url | alerta | limpio | 10 | MISP CIRCL, evento 57c821ca-f2ac-43e7-a2e4-4470950d210f, tlp:white, atributo url |
| MISP-0868 | url | alerta | alerta | 35 | MISP CIRCL, evento 57b5a125-6cd0-4060-926d-4bf7950d210f, tlp:white, atributo url |
| MISP-0869 | url | alerta | alerta | 60 | MISP CIRCL, evento 59b2544f-ada4-4fc3-9d6a-4165950d210f, tlp:white, atributo url |
| MISP-0870 | url | alerta | limpio | 0 | MISP CIRCL, evento 5894bd56-d458-489f-a692-41d102de0b81, tlp:white, atributo url |
| MISP-0871 | url | alerta | alerta | 35 | MISP CIRCL, evento 59663a31-f174-44a6-adb7-4339950d210f, tlp:white, atributo url |
| MISP-0872 | url | alerta | alerta | 35 | MISP CIRCL, evento 589a2465-af44-4854-8eea-468d950d210f, tlp:white, atributo url |
| MISP-0873 | url | alerta | alerta | 35 | MISP CIRCL, evento 5720a8c0-9064-4e32-b7ad-4f7e950d210f, tlp:white, atributo url |
| MISP-0874 | url | alerta | limpio | 0 | MISP CIRCL, evento 78deca96-305c-4582-9cd8-c5c39dcc2ab1, tlp:clear, atributo url |
| MISP-0875 | url | alerta | alerta | 35 | MISP CIRCL, evento 5603c00a-e4d0-42e1-a0b7-85ab950d210b, tlp:white, atributo url |
| MISP-0876 | url | alerta | alerta | 60 | MISP CIRCL, evento 596f75c0-9118-4b4c-958b-1921950d210f, tlp:white, atributo url |
| MISP-0877 | url | alerta | alerta | 35 | MISP CIRCL, evento 5a390de6-4a58-4a19-89fb-4620950d210f, tlp:white, atributo url |
| MISP-0878 | url | alerta | alerta | 25 | MISP CIRCL, evento 588a1640-bcac-4dc1-b9da-435802de0b81, tlp:white, atributo url |
| MISP-0879 | url | alerta | alerta | 35 | MISP CIRCL, evento 5c125ad1-a1a8-495e-ae07-48bd950d210f, tlp:white, atributo url |
| MISP-0880 | url | alerta | alerta | 25 | MISP CIRCL, evento 580dc270-81d8-49fa-91cd-417d950d210f, tlp:white, atributo url |
| MISP-0881 | url | alerta | limpio | 10 | MISP CIRCL, evento 5705186a-a7f0-4309-89be-5094950d210f, tlp:white, atributo url |
| MISP-0882 | url | alerta | alerta | 35 | MISP CIRCL, evento 58c6915b-50e8-431f-a9ed-420b950d210f, tlp:white, atributo url |
| MISP-0883 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c4cb9a7-0454-42eb-8f63-383368f8e8cf, tlp:white, atributo url |
| MISP-0884 | url | alerta | alerta | 22 | MISP CIRCL, evento 5a708104-c8b0-4e69-8ac8-4db3950d210f, tlp:white, atributo url |
| MISP-0885 | url | alerta | alerta | 35 | MISP CIRCL, evento 56266091-a774-467e-b0f8-4d9c950d210b, tlp:white, atributo url |
| MISP-0886 | url | alerta | limpio | 10 | MISP CIRCL, evento 58007f1d-7a4c-4887-ba33-c28b950d210f, tlp:white, atributo url |
| MISP-0887 | url | alerta | alerta | 60 | MISP CIRCL, evento 5cd2e198-65ac-4a34-9499-4d17950d210f, tlp:white, atributo url |
| MISP-0888 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a69fdaf-0350-429a-b961-062f02de0b81, tlp:white, atributo url |
| MISP-0889 | url | alerta | alerta | 35 | MISP CIRCL, evento 56de9384-a9ac-42fe-9b69-49d1950d210f, tlp:white, atributo url |
| MISP-0890 | url | alerta | limpio | 10 | MISP CIRCL, evento 552e76b6-3b44-410e-a0a9-4fec950d210b, tlp:white, atributo url |
| MISP-0891 | url | alerta | limpio | 10 | MISP CIRCL, evento 568e62b7-0930-4398-a617-4147950d210f, tlp:white, atributo url |
| MISP-0892 | url | alerta | limpio | 0 | MISP CIRCL, evento d67bfbe0-e01d-4e2e-8a56-214805d85aee, tlp:clear, atributo url |
| MISP-0893 | url | alerta | limpio | 10 | MISP CIRCL, evento 5cd2770d-27fc-4e41-8bfe-476e950d210f, tlp:white, atributo url |
| MISP-0894 | url | alerta | alerta | 25 | MISP CIRCL, evento 5836e0bd-461c-4b54-afba-4448950d210f, tlp:white, atributo url |
| MISP-0895 | url | alerta | limpio | 10 | MISP CIRCL, evento b6ae21ad-670a-4c81-a61f-78d76ae3bdfa, tlp:clear, atributo url |
| MISP-0896 | url | alerta | alerta | 25 | MISP CIRCL, evento 588a7bc4-7a38-45c7-bc6f-215902de0b81, tlp:white, atributo url |
| MISP-0897 | url | alerta | limpio | 10 | MISP CIRCL, evento 5717777b-a8b4-4876-b060-4339950d210f, tlp:white, atributo url |
| MISP-0898 | url | alerta | alerta | 60 | MISP CIRCL, evento 0b988513-9535-42f0-9ebc-5d6aec2e1c79, tlp:white, atributo url |
| MISP-0899 | url | alerta | limpio | 10 | MISP CIRCL, evento 58b532d4-db1c-4cdd-8615-4bb502de0b81, tlp:white, atributo url |
| MISP-0900 | url | alerta | limpio | 10 | MISP CIRCL, evento 57b5a125-6cd0-4060-926d-4bf7950d210f, tlp:white, atributo url |
| MISP-0901 | url | alerta | limpio | 10 | MISP CIRCL, evento 58dcfe62-ed84-4e5e-b293-4991950d210f, tlp:white, atributo url |
| MISP-0902 | url | alerta | alerta | 35 | MISP CIRCL, evento 570669fe-4138-40e0-ba49-4990950d210f, tlp:white, atributo url |
| MISP-0903 | url | alerta | limpio | 0 | MISP CIRCL, evento 584a6066-ea54-4894-8e9f-4d6f950d210f, tlp:white, atributo url |
| MISP-0904 | url | alerta | alerta | 35 | MISP CIRCL, evento 5e30d3b9-b330-44ac-8104-97af950d210f, tlp:white, atributo url |
| MISP-0905 | url | alerta | limpio | 10 | MISP CIRCL, evento 57062927-2a54-4d6a-89c4-37ea950d210f, tlp:white, atributo url |
| MISP-0906 | url | alerta | limpio | 19 | MISP CIRCL, evento 5cd499b7-5584-4d95-864b-d56f950d210f, tlp:white, atributo url |
| MISP-0907 | url | alerta | alerta | 35 | MISP CIRCL, evento 59a25cc4-e870-4bef-a7d1-48a802de0b81, tlp:white, atributo url |
| MISP-0908 | url | alerta | limpio | 10 | MISP CIRCL, evento 571f489a-26e4-403c-948f-4aff950d210f, tlp:white, atributo url |
| MISP-0909 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c3f3eca-3ce8-4bb0-8f24-43c0950d210f, tlp:white, atributo url |
| MISP-0910 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c6baef6-fca0-446e-b0b1-ac45950d210f, tlp:white, atributo url |
| MISP-0911 | url | alerta | limpio | 10 | MISP CIRCL, evento 5bbe03c3-0ec0-4ee7-949b-4e3c950d210f, tlp:white, atributo url |
| MISP-0912 | url | alerta | alerta | 50 | MISP CIRCL, evento 57557d45-1590-4513-925d-4516950d210f, tlp:white, atributo url |
| MISP-0913 | url | alerta | limpio | 0 | MISP CIRCL, evento 5d7dba44-67d4-4fad-b919-4c2d950d210f, tlp:white, atributo url |
| MISP-0914 | url | alerta | limpio | 0 | MISP CIRCL, evento 5bfc6891-b838-44fe-bc17-16b702de0b81, tlp:white, atributo url |
| MISP-0915 | url | alerta | limpio | 15 | MISP CIRCL, evento 5abf6421-c1b8-477b-a9d2-9c0902de0b81, tlp:white, atributo url |
| MISP-0916 | url | alerta | alerta | 35 | MISP CIRCL, evento 58e743e1-3008-4198-a310-4c82950d210f, tlp:white, atributo url |
| MISP-0917 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ee6d8c-0650-4c8a-9dfa-4f31950d210f, tlp:white, atributo url |
| MISP-0918 | url | alerta | limpio | 10 | MISP CIRCL, evento 56313b33-93f0-426f-99ea-26bc950d210b, tlp:white, atributo url |
| MISP-0919 | url | alerta | alerta | 25 | MISP CIRCL, evento 5a3bd35f-7140-48d0-8b88-4555950d210f, tlp:white, atributo url |
| MISP-0920 | url | alerta | limpio | 10 | MISP CIRCL, evento 578e31c3-c0a4-4113-9df2-4449950d210f, tlp:white, atributo url |
| MISP-0921 | url | alerta | limpio | 10 | MISP CIRCL, evento 5968d8bc-9874-4fc2-ab64-4d7c950d210f, tlp:white, atributo url |
| MISP-0922 | url | alerta | limpio | 10 | MISP CIRCL, evento 58b532d4-db1c-4cdd-8615-4bb502de0b81, tlp:white, atributo url |
| MISP-0923 | url | alerta | alerta | 35 | MISP CIRCL, evento 5e30d3b9-b330-44ac-8104-97af950d210f, tlp:white, atributo url |
| MISP-0924 | url | alerta | limpio | 14 | MISP CIRCL, evento 5743f37c-c11c-426d-843b-4d83950d210f, tlp:white, atributo url |
| MISP-0925 | url | alerta | limpio | 10 | MISP CIRCL, evento 5c4a2972-fd10-4470-936d-4d2a02de0b81, tlp:white, atributo url |
| MISP-0926 | url | alerta | limpio | 0 | MISP CIRCL, evento 5a339ef9-a768-4af7-88b3-7f21950d210f, tlp:white, atributo url |
| MISP-0927 | url | alerta | alerta | 35 | MISP CIRCL, evento 5914d3ff-4afc-46e0-88cf-bd5202de0b81, tlp:white, atributo url |
| MISP-0928 | url | alerta | limpio | 0 | MISP CIRCL, evento 3dd18ce2-fa55-4f0d-b88e-7d4144cb0dcb, tlp:white, atributo url |
| MISP-0929 | url | alerta | alerta | 45 | MISP CIRCL, evento 56e7c415-a5e4-4c07-88a1-420f950d210f, tlp:white, atributo url |
| MISP-0930 | url | alerta | alerta | 35 | MISP CIRCL, evento 5a390de6-4a58-4a19-89fb-4620950d210f, tlp:white, atributo url |
| MISP-0931 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b0ac341-a6cc-4407-8ef0-448202de0b81, tlp:white, atributo url |
| MISP-0932 | url | alerta | alerta | 35 | MISP CIRCL, evento 5997e84c-58b8-4652-a5cc-7d9602de0b81, tlp:white, atributo url |
| MISP-0933 | url | alerta | limpio | 10 | MISP CIRCL, evento 552e76b6-3b44-410e-a0a9-4fec950d210b, tlp:white, atributo url |
| MISP-0934 | url | alerta | alerta | 25 | MISP CIRCL, evento 59f6f4a5-0e10-4c36-9c71-5690c25ed030, tlp:white, atributo url |
| MISP-0935 | url | alerta | alerta | 44 | MISP CIRCL, evento 56e177ef-38cc-441b-a398-4f66950d210f, tlp:white, atributo url |
| MISP-0936 | url | alerta | alerta | 35 | MISP CIRCL, evento 5791cf23-9e10-4537-9f59-4c55950d210f, tlp:white, atributo url |
| MISP-0937 | url | alerta | limpio | 10 | MISP CIRCL, evento 5ac7752d-a430-4606-8d2b-06b4950d210f, tlp:white, atributo url |
| MISP-0938 | url | alerta | limpio | 0 | MISP CIRCL, evento 5b6aad49-a01c-4070-aba8-4b32950d210f, tlp:white, atributo url |
| MISP-0939 | url | alerta | alerta | 25 | MISP CIRCL, evento 5914d3ff-4afc-46e0-88cf-bd5202de0b81, tlp:white, atributo url |
| MISP-0940 | url | alerta | alerta | 60 | MISP CIRCL, evento 0b988513-9535-42f0-9ebc-5d6aec2e1c79, tlp:white, atributo url |
| MISP-0941 | url | alerta | limpio | 0 | MISP CIRCL, evento 5d832991-f5e4-4623-945f-4bf6950d210f, tlp:white, atributo url |
| MISP-0942 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a1e6e1d-4cc0-4ce6-aeba-7e44950d210f, tlp:white, atributo url |
| MISP-0943 | url | alerta | alerta | 25 | MISP CIRCL, evento 578cd192-e448-45a8-abca-497a950d210f, tlp:white, atributo url |
| MISP-0944 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b337e5f-4810-4cbe-bb0e-4b79950d210f, tlp:white, atributo url |
| MISP-0945 | url | alerta | alerta | 35 | MISP CIRCL, evento 59afedbe-12f4-4585-9048-4b8b950d210f, tlp:white, atributo url |
| MISP-0946 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c9b92ae-0428-46ef-9ced-4d47950d210f, tlp:white, atributo url |
| MISP-0947 | url | alerta | limpio | 10 | MISP CIRCL, evento 5a57af9d-a0ec-4e54-a44d-483302de0b81, tlp:white, atributo url |
| MISP-0948 | url | alerta | limpio | 10 | MISP CIRCL, evento 57bf5c07-6b40-428e-8f68-4a9a02de0b81, tlp:white, atributo url |
| MISP-0949 | url | alerta | limpio | 10 | MISP CIRCL, evento 5746bc01-151c-4f41-a957-4b5b950d210f, tlp:white, atributo url |
| MISP-0950 | url | alerta | alerta | 35 | MISP CIRCL, evento 5cc92e5a-c624-4343-8352-40fd02de0b81, tlp:white, atributo url |
| MISP-0951 | url | alerta | limpio | 0 | MISP CIRCL, evento 57b5bfb6-f0d8-4a7e-b860-4ca6950d210f, tlp:white, atributo url |
| MISP-0952 | url | alerta | alerta | 35 | MISP CIRCL, evento 5ce8f7f8-8584-40c3-b33b-4660950d210f, tlp:white, atributo url |
| MISP-0953 | url | alerta | alerta | 35 | MISP CIRCL, evento 5880bb50-2330-42a3-a253-4c08950d210f, tlp:white, atributo url |
| MISP-0954 | url | alerta | limpio | 10 | MISP CIRCL, evento 59b2ada6-f428-4476-b218-7c5a950d210f, tlp:white, atributo url |
| MISP-0955 | url | alerta | alerta | 35 | MISP CIRCL, evento 5d2cae34-7564-4049-b9c4-4ae902de0b81, tlp:white, atributo url |
| MISP-0956 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e962e9-ed10-48d8-b885-4bcd950d210f, tlp:white, atributo url |
| MISP-0957 | url | alerta | limpio | 0 | MISP CIRCL, evento 5c3f3eca-3ce8-4bb0-8f24-43c0950d210f, tlp:white, atributo url |
| MISP-0958 | url | alerta | alerta | 60 | MISP CIRCL, evento 5d108ff9-9c70-4fbe-932d-acd8950d210f, tlp:white, atributo url |
| MISP-0959 | url | alerta | limpio | 0 | MISP CIRCL, evento 5d832991-f5e4-4623-945f-4bf6950d210f, tlp:white, atributo url |
| MISP-0960 | url | alerta | limpio | 0 | MISP CIRCL, evento dfd47825-5536-4360-833f-b72868ce8a2a, tlp:clear, atributo url |
| MISP-0961 | url | alerta | limpio | 0 | MISP CIRCL, evento 5eddeee6-22ec-419b-8634-429602de0b81, tlp:white, atributo url |
| MISP-0962 | url | alerta | alerta | 35 | MISP CIRCL, evento 5ba7542d-feb4-4a10-8aaa-4f0102de0b81, tlp:white, atributo url |
| MISP-0963 | url | alerta | alerta | 25 | MISP CIRCL, evento 5add984c-c0f0-41b0-8ff0-4f6d950d210f, tlp:white, atributo url |
| MISP-0964 | url | alerta | limpio | 10 | MISP CIRCL, evento 5ce1619d-beec-42e3-93f5-4742950d210f, tlp:white, atributo url |
| MISP-0965 | url | alerta | alerta | 35 | MISP CIRCL, evento 5a57af9d-a0ec-4e54-a44d-483302de0b81, tlp:white, atributo url |
| MISP-0966 | url | alerta | limpio | 10 | MISP CIRCL, evento 572efbbc-ba08-4a82-b879-400d02de0b81, tlp:white, atributo url |
| MISP-0967 | url | alerta | alerta | 35 | MISP CIRCL, evento 5a54ca42-e9a0-4d71-a9e6-4f9b950d210f, tlp:white, atributo url |
| MISP-0968 | url | alerta | limpio | 14 | MISP CIRCL, evento 570f47a0-ee58-4aa8-ac55-96e4950d210f, tlp:white, atributo url |
| MISP-0969 | url | alerta | limpio | 0 | MISP CIRCL, evento 5ccadba6-6454-41dc-9a92-4fce950d210f, tlp:white, atributo url |
| MISP-0970 | url | alerta | limpio | 14 | MISP CIRCL, evento 55c2797f-1cd0-4d5f-92b9-4f93950d210b, tlp:white, atributo url |
| MISP-0971 | url | alerta | limpio | 10 | MISP CIRCL, evento 59a3bc82-f214-4bef-ab11-461b950d210f, tlp:white, atributo url |
| MISP-0972 | url | alerta | alerta | 60 | MISP CIRCL, evento 5e33608b-9604-494a-b9b7-4fa6950d210f, tlp:white, atributo url |
| MISP-0973 | url | alerta | limpio | 10 | MISP CIRCL, evento 5b58311f-df38-4c0f-a1dd-4655950d210f, tlp:white, atributo url |
| MISP-0974 | url | alerta | limpio | 10 | MISP CIRCL, evento 57ceb0ac-a22c-4bdd-835b-4404950d210f, tlp:white, atributo url |
| MISP-0975 | url | alerta | alerta | 39 | MISP CIRCL, evento 758d96ed-9dd4-4009-9270-65f2c3dd30cc, tlp:white, atributo url |
| MISP-0976 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e12e66-f01c-41be-afea-4d9a950d210f, tlp:white, atributo url |
| MISP-0977 | url | alerta | limpio | 0 | MISP CIRCL, evento 78deca96-305c-4582-9cd8-c5c39dcc2ab1, tlp:clear, atributo url |
| MISP-0978 | url | alerta | limpio | 10 | MISP CIRCL, evento 56e962e9-ed10-48d8-b885-4bcd950d210f, tlp:white, atributo url |
| MISP-0979 | url | alerta | alerta | 35 | MISP CIRCL, evento c5077ce0-6f6a-4f1a-b5b8-18c087806d07, tlp:clear, atributo url |
| MISP-0980 | url | alerta | limpio | 10 | MISP CIRCL, evento 5c1def50-7570-4012-bbe0-46e202de0b81, tlp:white, atributo url |
| MISP-0981 | url | alerta | limpio | 0 | MISP CIRCL, evento d67bfbe0-e01d-4e2e-8a56-214805d85aee, tlp:clear, atributo url |
| MISP-0982 | url | alerta | limpio | 10 | MISP CIRCL, evento 59b2af44-f68c-41ab-869e-7f0b950d210f, tlp:white, atributo url |
| MISP-0983 | url | alerta | limpio | 10 | MISP CIRCL, evento 56df115b-5030-4328-a9ee-4484950d210f, tlp:white, atributo url |
| MISP-0984 | url | alerta | limpio | 0 | MISP CIRCL, evento 2ec1f538-1915-4636-8b38-101cb1efce5e, tlp:white, atributo url |
| MISP-0985 | url | alerta | alerta | 35 | MISP CIRCL, evento 588867a4-c470-4914-b854-d3f6950d210f, tlp:white, atributo url |
| MISP-0986 | url | alerta | alerta | 60 | MISP CIRCL, evento 5e5709a4-8850-453e-9f11-275a0a0a020f, tlp:white, atributo url |
| MISP-0987 | url | alerta | limpio | 10 | MISP CIRCL, evento 588df693-0480-41bd-b8fd-4e9302de0b81, tlp:white, atributo url |
| MISP-0988 | url | alerta | alerta | 40 | MISP CIRCL, evento 557e78b6-91ec-4123-87df-424f950d210b, tlp:white, atributo url |
| MISP-0989 | url | alerta | limpio | 10 | MISP CIRCL, evento 591334cc-3b68-47fc-acc9-4763950d210f, tlp:white, atributo url |
| MISP-0990 | url | alerta | alerta | 35 | MISP CIRCL, evento 5603c00a-e4d0-42e1-a0b7-85ab950d210b, tlp:white, atributo url |
| MISP-0991 | url | alerta | alerta | 35 | MISP CIRCL, evento 5e761095-13f8-422c-837a-4aa60a0a020f, tlp:white, atributo url |
| MISP-0992 | url | alerta | limpio | 10 | MISP CIRCL, evento 58fce117-452c-42ed-a2dc-b64a950d210f, tlp:white, atributo url |
| MISP-0993 | url | alerta | limpio | 10 | MISP CIRCL, evento 59ad30ab-de10-4514-ae4d-cf66950d210f, tlp:white, atributo url |
| MISP-0994 | url | alerta | limpio | 0 | MISP CIRCL, evento 57b5bfb6-f0d8-4a7e-b860-4ca6950d210f, tlp:white, atributo url |
| MISP-0995 | url | alerta | alerta | 53 | MISP CIRCL, evento 5a5deec2-afe0-4036-a218-49c3950d210f, tlp:white, atributo url |
| MISP-0996 | url | alerta | limpio | 10 | MISP CIRCL, evento 599aa9ab-dd20-4ae1-a3fa-41b5950d210f, tlp:white, atributo url |
| MISP-0997 | url | alerta | alerta | 60 | MISP CIRCL, evento 57153590-f73c-49fa-be4b-4737950d210f, tlp:white, atributo url |
| MISP-0998 | url | alerta | limpio | 10 | MISP CIRCL, evento 59f04ba5-e890-4534-8fa9-47dd950d210f, tlp:white, atributo url |
| MISP-0999 | url | alerta | limpio | 18 | MISP CIRCL, evento 5a37ccac-13e4-4703-9487-4070950d210f, tlp:white, atributo url |
| MISP-1000 | url | alerta | limpio | 0 | MISP CIRCL, evento 5d5bfb96-ff34-4470-9107-cfdc950d210f, tlp:white, atributo url |
| MISPD-0001 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 55c902ef-1910-4904-8cee-41cc950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0002 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57d91b04-fabc-46fe-8d05-441d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0003 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 4b825576-e9e3-4f7b-a9a7-e0ad91550ea2, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0004 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56b06594-da3c-4126-bf81-4190950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0005 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 582448cc-8644-4ca1-81df-4b86950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0006 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c581c0c-8fc4-4251-a046-4ed1950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0007 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5526addb-a21c-4024-b3d6-5bf3950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0008 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5526addb-a21c-4024-b3d6-5bf3950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0009 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56dd5f62-b5c8-4310-8c6f-4c03950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0010 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 4b825576-e9e3-4f7b-a9a7-e0ad91550ea2, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0011 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 55c902ef-1910-4904-8cee-41cc950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0012 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c581c0c-8fc4-4251-a046-4ed1950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0013 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c43d9b-61a4-43b7-985b-4558950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0014 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58db5ea0-8440-4687-b86f-4dd4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0015 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5b1154e7-9c00-4159-b091-5fb80acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0016 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5614b57d-0f58-4c26-ad03-6aac950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0017 | dominio | alerta | limpio | 0 | MISP CIRCL, evento d1c399c5-3b2e-4f4d-aef6-6ccfe93cd1ec, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0018 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59259700-5778-40e2-9800-b458950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0019 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 56b06c17-0b4c-4a9d-b71b-43f3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0020 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55473cb9-db8c-416e-8b3c-ce99950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0021 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56b06c17-0b4c-4a9d-b71b-43f3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0022 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58db5ea0-8440-4687-b86f-4dd4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0023 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5730965a-fa18-43d4-8692-4296950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0024 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5614b57d-0f58-4c26-ad03-6aac950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0025 | dominio | alerta | limpio | 0 | MISP CIRCL, evento d1c399c5-3b2e-4f4d-aef6-6ccfe93cd1ec, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0026 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 56dd5f62-b5c8-4310-8c6f-4c03950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0027 | dominio | alerta | alerta | 25 | MISP CIRCL, evento 59934414-7a54-4169-9f19-4ebd02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0028 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 59b2b3c1-f0e0-4c07-9577-7f0b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0029 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 34237efb-adf4-452b-a322-0cbed70c7b33, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0030 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 0f5d36d5-9eda-429f-8c72-bdfaa7b6a750, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0031 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 563a0656-bfa0-4e80-90df-a033950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0032 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57bd7251-390c-4ee2-accd-4f69950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0033 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58fdc3f2-69b4-4aba-a5ec-4a2f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0034 | dominio | alerta | alerta | 25 | MISP CIRCL, evento 59934414-7a54-4169-9f19-4ebd02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0035 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5cbc6f5e-a058-4a70-ba80-4b8902de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0036 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 0f5d36d5-9eda-429f-8c72-bdfaa7b6a750, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0037 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5799af90-d8b4-416a-b5fb-49dc950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0038 | dominio | alerta | limpio | 0 | MISP CIRCL, evento a9f67dbb-ba26-4635-be1d-0780bc140897, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0039 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5b1154e7-9c00-4159-b091-5fb80acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0040 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 559e36b0-e924-4c3d-b7a0-4a74950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0041 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 555cacaa-4a44-43f0-909e-919a950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0042 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 54c60f43-b084-453a-a162-4e08950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0043 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 572a1a62-2510-4a7e-b983-4793950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0044 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b115d30-5fe8-4016-a4d5-5fb80acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0045 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5af5a58a-66f4-4eaf-b946-59320acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0046 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a41df-b920-4f52-bbc3-4abd950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0047 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 54c60f43-b084-453a-a162-4e08950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0048 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5900a0d3-4c08-4f82-a9ae-2c2f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0049 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55b7c901-614c-44d1-a638-440e950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0050 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593e830b-a7e0-481c-b1a1-4390950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0051 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 559e36b0-e924-4c3d-b7a0-4a74950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0052 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 21daf42e-7045-461c-8656-ff9894186820, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0053 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5d13ce08-14f8-414c-a7d2-4cee02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0054 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 931832a0-f7dc-4088-b0d0-9808ad05d585, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0055 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 6021536f-a808-4b9c-8136-d7460aba047c, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0056 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 7cf90d8d-61f0-4e36-8083-15f66e3556ad, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0057 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 582448cc-8644-4ca1-81df-4b86950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0058 | dominio | alerta | limpio | 0 | MISP CIRCL, evento a9f67dbb-ba26-4635-be1d-0780bc140897, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0059 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59d7d6ca-34f4-4bec-b700-4afa02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0060 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5922e0ac-0314-43d5-b36e-4ac4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0061 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 159de01c-e6db-46c9-98a2-5434584086d5, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0062 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55d341da-f5d4-47a4-9095-467a950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0063 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5744128d-ede0-41a8-8497-41f0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0064 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 55bb31a3-dcf4-4731-acdd-4851950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0065 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 56d68f5a-adc8-4d6b-a688-5e5d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0066 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5aa7b639-62d8-46e6-be6c-4db8950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0067 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59f889d2-b1a4-44f9-a31e-256c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0068 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 544f8aa7-9224-46ad-a73f-30f9950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0069 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5943a31f-8a90-4206-b02e-4b5b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0070 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57cebd3b-3b9c-4f70-95ff-414d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0071 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b115d30-5fe8-4016-a4d5-5fb80acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0072 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 59f889d2-b1a4-44f9-a31e-256c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0073 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a044feb-cda0-4844-b5f0-2214950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0074 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55a76999-52e4-45c0-ac44-2ce2950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0075 | dominio | alerta | limpio | 8 | MISP CIRCL, evento 5a38dd78-f12c-4c15-8b98-c4d6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0076 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55eecc81-b630-4157-b757-e538950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0077 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 594a23b3-e954-44cd-98d7-4e2a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0078 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 56eac220-9900-4d35-bb22-461b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0079 | dominio | alerta | limpio | 10 | MISP CIRCL, evento 56b06b70-4aa8-4b49-87c6-4ef6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0080 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57d2cf18-fa64-4a18-978e-4b6e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0081 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55473cb9-db8c-416e-8b3c-ce99950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0082 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5d13ce08-14f8-414c-a7d2-4cee02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0083 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 931832a0-f7dc-4088-b0d0-9808ad05d585, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0084 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5783a00e-27d8-4e5a-ac92-aec6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0085 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5799af90-d8b4-416a-b5fb-49dc950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0086 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a3cbdf8-172c-4738-9b96-c31d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0087 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 56e95df6-ed08-469a-9a5d-4fc6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0088 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 57ab2b08-fcd8-48b2-ba43-4cf3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0089 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57cebd3b-3b9c-4f70-95ff-414d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0090 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 544f8aa7-9224-46ad-a73f-30f9950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0091 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56e33b31-a500-454f-8256-435a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0092 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 4b475a5f-ea47-4f2f-aea3-d8ba9bd1b6b6, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0093 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c6ac4c-c60c-4f79-a38f-b666950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0094 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 56b06b70-4aa8-4b49-87c6-4ef6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0095 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a3cbdf8-172c-4738-9b96-c31d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0096 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5ce8f7f8-8584-40c3-b33b-4660950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0097 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 55bb31a3-dcf4-4731-acdd-4851950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0098 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5a5deec2-afe0-4036-a218-49c3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0099 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5902e33b-5f04-44d9-8260-427e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0100 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b7cd9e-57e4-42c6-b1ce-440d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0101 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 87e34242-cf13-466b-ad52-6e5feb07be4e, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0102 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5617efa2-569c-44f0-83d4-4d3d950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0103 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59f4a30d-fdf8-4617-b6ab-45df02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0104 | dominio | alerta | limpio | 0 | MISP CIRCL, evento d353f73e-4c80-4cc8-84c1-940b4899df95, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0105 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 4b475a5f-ea47-4f2f-aea3-d8ba9bd1b6b6, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0106 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5614b358-9c54-4b33-96f6-742d950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0107 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593e830b-a7e0-481c-b1a1-4390950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0108 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b337664-88a4-4764-a97f-205b0acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0109 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 546bc3e8-d498-4e0c-b169-f2ea950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0110 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55d341da-f5d4-47a4-9095-467a950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0111 | dominio | alerta | alerta | 45 | MISP CIRCL, evento 5d2cae34-7564-4049-b9c4-4ae902de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0112 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57b320b4-4e08-44aa-89b9-428a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0113 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 578cca12-1490-4cee-85de-4c29950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0114 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 6021536f-a808-4b9c-8136-d7460aba047c, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0115 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59318aac-4e04-4616-9682-43ff950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0116 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56cdcbde-4fb4-4523-b01d-ff01950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0117 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5a5deec2-afe0-4036-a218-49c3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0118 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57bea9ac-bb00-4243-be64-bbe9950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0119 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59318aac-4e04-4616-9682-43ff950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0120 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59281443-312c-4b77-aef7-447d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0121 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58b87da8-48a4-4d5a-aac4-6a4902de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0122 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c43d9b-61a4-43b7-985b-4558950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0123 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5cbc6f5e-a058-4a70-ba80-4b8902de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0124 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5acdb4d0-b534-4713-9612-4a1d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0125 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5720accd-dd28-45f8-80e5-4605950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0126 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 59ba873e-5c9c-4b00-9c3b-422d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0127 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b141e8e-1d54-42df-ae6b-5c4802de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0128 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57469dce-e55c-4edc-8e0b-43a6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0129 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57db9b97-4ad8-41d7-8c98-4cbb950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0130 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 572a1a62-2510-4a7e-b983-4793950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0131 | dominio | alerta | limpio | 0 | MISP CIRCL, evento f45fe125-7f3f-4335-bf74-5ab61eb5b645, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0132 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ba805d-d674-4156-bcc6-473b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0133 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 196cf336-896a-4cc1-9aa9-3480ecd9cf27, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0134 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57317fb9-814c-466d-9151-4594950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0135 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 563a0656-bfa0-4e80-90df-a033950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0136 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5aa7b639-62d8-46e6-be6c-4db8950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0137 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57d283a1-9528-4be3-9553-46e5950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0138 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 546bc3e8-d498-4e0c-b169-f2ea950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0139 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5667e3ea-cec4-4a67-b7c0-f7a9950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0140 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a8d2377-208c-4330-908f-4818950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0141 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 592c3a88-9578-4f8a-8540-4fa5950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0142 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55355951-0354-4d8a-8148-1bf9950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0143 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58e7464f-8a5c-44bf-b478-4448950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0144 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b7f2a6-e0bc-431c-af2f-4b18950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0145 | dominio | alerta | limpio | 0 | MISP CIRCL, evento cd8b9093-e319-4719-81b3-04a275b2f048, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0146 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 594b8afd-daac-4cf6-8784-4a9b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0147 | dominio | alerta | limpio | 15 | MISP CIRCL, evento f45fe125-7f3f-4335-bf74-5ab61eb5b645, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0148 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b608c59-6328-49e7-af04-22de0acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0149 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 59b286e5-9604-4c1c-a51b-423b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0150 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5acdb4d0-b534-4713-9612-4a1d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0151 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5617efa2-569c-44f0-83d4-4d3d950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0152 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59e8c165-4460-4066-baa8-35d6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0153 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b60b046-c0c8-49ce-aa97-437a02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0154 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59eb345d-34f0-4fc6-b785-2ace02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0155 | dominio | alerta | limpio | 10 | MISP CIRCL, evento 556d5db3-e464-477f-96de-adf2950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0156 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57721299-5610-4220-97b0-4329950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0157 | dominio | alerta | limpio | 0 | MISP CIRCL, evento cd8b9093-e319-4719-81b3-04a275b2f048, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0158 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57d6c85d-01c8-41ba-8ec2-40e7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0159 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5af5a46d-52e8-4740-997c-56790acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0160 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5b1e79b9-cf9c-4072-b420-4be0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0161 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58f0bb56-ce80-4f18-88b6-4577950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0162 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57447e7c-91fc-48e4-80b0-67a0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0163 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a5de39e-cb60-4839-af53-c1be950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0164 | dominio | alerta | alerta | 33 | MISP CIRCL, evento 5a3b6be0-1924-4671-8829-d895950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0165 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 578399b0-5b4c-4ddd-b1ad-4a2d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0166 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c06b68-3140-4c25-9335-4724950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0167 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b337e5f-4810-4cbe-bb0e-4b79950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0168 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 5759bcc0-15c0-4906-8c93-46f1950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0169 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 592c3d78-98c8-4d15-bf25-4522950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0170 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 4dd5ab8b-f4dd-4d69-9873-745dd8196b94, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0171 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59d8f433-4934-4b7e-a2e3-43ea950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0172 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5902e33b-5f04-44d9-8260-427e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0173 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 0ebe51c2-31f1-4ba4-b7ab-1f5e62531e45, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0174 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5721c2e4-05ec-4af3-9264-411b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0175 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5943a31f-8a90-4206-b02e-4b5b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0176 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55d58a12-3644-4378-8ca9-44a6950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0177 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5922e0ac-0314-43d5-b36e-4ac4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0178 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58c06aeb-ea6c-48ee-a973-489502de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0179 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 574efbb3-e924-4d54-a701-43a1950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0180 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55b7c901-614c-44d1-a638-440e950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0181 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5bcdcd27-03e4-4118-9f82-46c3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0182 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 7315018a-36ea-47b4-b3e6-3c68b58788bf, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0183 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5847c9b1-9114-4e0c-afe8-d9c6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0184 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b141e8e-1d54-42df-ae6b-5c4802de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0185 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5703b3c1-e6a4-421a-a394-440f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0186 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c98935-5fdc-4632-8d61-4af1950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0187 | dominio | alerta | alerta | 45 | MISP CIRCL, evento 5759bcc0-15c0-4906-8c93-46f1950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0188 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 08c5fe06-4375-4fce-a555-b02352cef2d6, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0189 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56eac220-9900-4d35-bb22-461b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0190 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 308d9f5c-4650-4548-9e2a-38a33a0a4c9a, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0191 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57e0c08d-4330-42c0-9c8f-4c8d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0192 | dominio | alerta | alerta | 23 | MISP CIRCL, evento 594b8afd-daac-4cf6-8784-4a9b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0193 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 56056045-6158-4b49-8a23-cfaf950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0194 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 596f5959-4fd4-4d5c-9878-46e3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0195 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5950fd85-deb8-4a7d-92c9-4ba8950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0196 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56cdcbde-4fb4-4523-b01d-ff01950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0197 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5af14dc2-e6fc-41be-a917-865d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0198 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 576afc2a-6fd8-4b0d-949b-347902de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0199 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5744128d-ede0-41a8-8497-41f0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0200 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58b532d4-db1c-4cdd-8615-4bb502de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0201 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b7f2a6-e0bc-431c-af2f-4b18950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0202 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a99c5-79cc-411c-ac6d-3089950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0203 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57738bb1-bcc4-443e-a002-4590950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0204 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ba805d-d674-4156-bcc6-473b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0205 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a4041-f17c-4fdc-bc58-46b3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0206 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b72bf0a-a300-4b09-9755-a4b00acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0207 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ca3ba5-b2b0-4473-b296-ff74950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0208 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b286e5-9604-4c1c-a51b-423b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0209 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c3f3eca-3ce8-4bb0-8f24-43c0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0210 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57bd7251-390c-4ee2-accd-4f69950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0211 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 08c5fe06-4375-4fce-a555-b02352cef2d6, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0212 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b3b7b6f-6234-45ea-be4f-ab8202de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0213 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59f04995-3b8c-4cf0-b555-4b26950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0214 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59c56225-d8d0-4c83-bfc5-403e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0215 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5851355e-eb60-4bfb-8cea-6e01950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0216 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 56b06594-da3c-4126-bf81-4190950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0217 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 56056045-6158-4b49-8a23-cfaf950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0218 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5894f679-33c8-4642-8e51-8cd902de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0219 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58e7464f-8a5c-44bf-b478-4448950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0220 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5bec8d43-b990-4129-a9f4-45d08064ab0b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0221 | dominio | alerta | limpio | 0 | MISP CIRCL, evento d353f73e-4c80-4cc8-84c1-940b4899df95, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0222 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5b6d858f-6cb0-4a06-b826-57f5950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0223 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5742c663-8c20-4538-810c-4576950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0224 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5773b18a-9710-4337-ae4c-4014950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0225 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57a88345-5254-4c97-954d-4ff8950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0226 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57f64039-dec0-4c41-b2eb-42e7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0227 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b2b3c1-f0e0-4c07-9577-7f0b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0228 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 0ebe51c2-31f1-4ba4-b7ab-1f5e62531e45, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0229 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55d58a12-3644-4378-8ca9-44a6950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0230 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 591bfbca-a168-4ca0-b1d8-4c14950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0231 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5857cf66-aa18-4681-bff7-08720a950b0c, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0232 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57874883-feb8-4538-9f4c-472c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0233 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 594a23b3-e954-44cd-98d7-4e2a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0234 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a05d1d7-5710-44c0-869f-4a52950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0235 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 56b06cf0-ac30-4472-93dd-44ce950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0236 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b6aad49-a01c-4070-aba8-4b32950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0237 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5ba7542d-feb4-4a10-8aaa-4f0102de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0238 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5b7e9b01-107c-416d-a38d-18ee0acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0239 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ddbaf9-3874-405c-b2e7-4770950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0240 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57f64039-dec0-4c41-b2eb-42e7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0241 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c06b68-3140-4c25-9335-4724950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0242 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59f87123-2624-486b-92c9-4f14950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0243 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5ea0b0dc-45d0-4d5e-bed5-4271950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0244 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 572754de-6fb8-4e96-887f-45ec950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0245 | dominio | alerta | limpio | 15 | MISP CIRCL, evento cf909fc3-0e55-4962-b462-2219981ea53c, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0246 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b2b505-0c68-4319-8278-7f0b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0247 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59c28f3a-fb10-480b-92df-4d79950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0248 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58a8e2b1-1010-47bc-ad21-b98e0288426a, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0249 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 560ad646-3e08-4331-87b2-cfb8950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0250 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59c8f958-be58-46da-8a21-4c5f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0251 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57469dce-e55c-4edc-8e0b-43a6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0252 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 42e5a5d8-59d6-4075-9c9d-2d334b9d74e1, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0253 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5730965a-fa18-43d4-8692-4296950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0254 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 572754de-6fb8-4e96-887f-45ec950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0255 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59c8f958-be58-46da-8a21-4c5f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0256 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a5de39e-cb60-4839-af53-c1be950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0257 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 576d3a39-fe90-4921-85cc-4e3c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0258 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 578cca12-1490-4cee-85de-4c29950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0259 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5b16dc9e-eb88-47b0-8ccd-fbae0acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0260 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57bea9ac-bb00-4243-be64-bbe9950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0261 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5bbe09c9-9040-4415-bd25-45b7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0262 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 7cf90d8d-61f0-4e36-8083-15f66e3556ad, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0263 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 580f62f3-271c-4ba1-8b07-4c0d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0264 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 591d566d-3ec0-4195-adb2-9f28950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0265 | dominio | alerta | alerta | 60 | MISP CIRCL, evento 57608399-aa20-4d2c-b03d-4a69950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0266 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c18091d-d158-41aa-88c7-4692950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0267 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a4041-f17c-4fdc-bc58-46b3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0268 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5566caa6-0590-4956-81bf-4179950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0269 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 1b2b6e15-3655-4648-afcb-c93214187736, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0270 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5950fd6b-2b68-42c6-9855-47cc950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0271 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58b7da09-466c-4c5e-bb8d-4dd2950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0272 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5cd2770d-27fc-4e41-8bfe-476e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0273 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5af5a58a-66f4-4eaf-b946-59320acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0274 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5847c9b1-9114-4e0c-afe8-d9c6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0275 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a41df-b920-4f52-bbc3-4abd950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0276 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5ba7542d-feb4-4a10-8aaa-4f0102de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0277 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5cd2770d-27fc-4e41-8bfe-476e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0278 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5d13be9e-bb04-4946-899d-409e02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0279 | dominio | alerta | limpio | 0 | MISP CIRCL, evento d67bfbe0-e01d-4e2e-8a56-214805d85aee, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0280 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 559f66e6-6e10-468f-9025-81c0950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0281 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55fa6843-4594-454d-bc79-4b0c950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0282 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57d6c85d-01c8-41ba-8ec2-40e7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0283 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5ccadba6-6454-41dc-9a92-4fce950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0284 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 576d3a39-fe90-4921-85cc-4e3c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0285 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57cd8beb-79e4-4497-931f-4249950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0286 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b6a0c8-ed80-4d1a-8693-4551950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0287 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 589046d9-01ac-40d2-b47d-e592950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0288 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 589327e5-227c-4236-a9b8-fafc950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0289 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a0066bf-f9bc-478a-afee-4410950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0290 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5783a00e-27d8-4e5a-ac92-aec6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0291 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b7cd9e-57e4-42c6-b1ce-440d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0292 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b9162c3-90b4-423b-bd69-28330acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0293 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 59b2b505-0c68-4319-8278-7f0b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0294 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 576afc2a-6fd8-4b0d-949b-347902de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0295 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55fa6843-4594-454d-bc79-4b0c950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0296 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 57780118-b304-434e-b78f-478d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0297 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58b532d4-db1c-4cdd-8615-4bb502de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0298 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57b320b4-4e08-44aa-89b9-428a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0299 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5af14dc2-e6fc-41be-a917-865d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0300 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5857cf66-aa18-4681-bff7-08720a950b0c, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0301 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c6aa95-f274-4fcf-8007-b664950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0302 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5cff57e0-94cc-4166-830c-48cf950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0303 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57db9b97-4ad8-41d7-8c98-4cbb950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0304 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56bf4797-aaf4-4e08-ab5f-6cf102de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0305 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 555de343-19c0-42e9-b793-ab11950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0306 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 591334cc-3b68-47fc-acc9-4763950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0307 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 560a3ca1-e110-476e-b730-4765950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0308 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 5c3862bd-cbb4-4373-854a-4507950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0309 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58904f8a-8a40-4894-8487-4a58950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0310 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 596f75c0-9118-4b4c-958b-1921950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0311 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5745b0f7-3af4-4b0f-aa89-456f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0312 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 551427fe-47ac-4247-93f0-c906950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0313 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ce3d45-fc70-4852-bf6d-46e4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0314 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58f0bb56-ce80-4f18-88b6-4577950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0315 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 574efbb3-e924-4d54-a701-43a1950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0316 | dominio | alerta | limpio | 0 | MISP CIRCL, evento f3290493-8f74-4220-aa04-b83408e37a0c, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0317 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 58539031-aa78-4da1-9289-487102de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0318 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57480ad9-8584-45c5-9a20-45d5950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0319 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 576a3d71-3fec-423a-86cd-3470950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0320 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c6aa95-f274-4fcf-8007-b664950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0321 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58c06aeb-ea6c-48ee-a973-489502de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0322 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59db9d5b-e49c-455a-8a95-409c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0323 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 568ee522-23ac-4002-b82d-4d1402de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0324 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a6d56-c9d4-44a5-af47-4b68950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0325 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59c28fbc-4cb4-45fd-9323-4f64950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0326 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c4240d-f048-4702-9aed-800e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0327 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b1a247e-2ca0-4132-9210-4b5c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0328 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 594a5e89-05fc-40b3-bf5a-4c9b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0329 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b7cbde-92e8-4e1d-bd1d-4049950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0330 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57db9e5a-8178-469b-8e29-4e5d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0331 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ccca18-b2fc-4249-8c20-49fd950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0332 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 594a858a-7bc0-48be-b2b3-2352950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0333 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57721299-5610-4220-97b0-4329950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0334 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c7e29f1-3930-4e14-8f67-4b6f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0335 | dominio | alerta | limpio | 0 | MISP CIRCL, evento fb6f4727-4993-4cc0-a177-56e37a0eddde, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0336 | dominio | alerta | limpio | 15 | MISP CIRCL, evento a52a070a-6925-41ea-94d8-56f0d85dc268, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0337 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5566bfdf-e550-4b40-8178-4b27950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0338 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 585251ea-ab8c-40bc-86e0-436b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0339 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b6d858f-6cb0-4a06-b826-57f5950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0340 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57447e7c-91fc-48e4-80b0-67a0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0341 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 576a3d71-3fec-423a-86cd-3470950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0342 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5d498330-f574-4889-bcc9-c53c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0343 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55c279fc-e814-4915-96dd-4f19950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0344 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 596f75c0-9118-4b4c-958b-1921950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0345 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5cff57e0-94cc-4166-830c-48cf950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0346 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56e986fb-08c0-442c-a3f3-5390950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0347 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 560ad646-3e08-4331-87b2-cfb8950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0348 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 59bf8143-8b5c-4146-b820-91d9950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0349 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5942404e-7c54-4842-8599-4037950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0350 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5637cc54-f260-4394-ba51-25ae950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0351 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 560994d3-73e8-4ae1-80e7-4c0c950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0352 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c6ac4c-c60c-4f79-a38f-b666950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0353 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57317fb9-814c-466d-9151-4594950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0354 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 551e8745-ace0-461c-b9eb-ce36950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0355 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c7d398-3440-41b9-8339-4e1e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0356 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5773b18a-9710-4337-ae4c-4014950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0357 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5de6335d-e128-4bc0-87e2-4db4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0358 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57dc1fe4-0d70-4dde-95fe-46e8950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0359 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b657a9-22b4-4223-a908-fc5a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0360 | dominio | alerta | alerta | 33 | MISP CIRCL, evento 5a3b6be0-1924-4671-8829-d895950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0361 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a7cae-4748-4556-b20e-4644950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0362 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 159de01c-e6db-46c9-98a2-5434584086d5, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0363 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b657a9-22b4-4223-a908-fc5a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0364 | dominio | alerta | alerta | 33 | MISP CIRCL, evento 594a5e89-05fc-40b3-bf5a-4c9b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0365 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 55c98ff2-f2fc-4284-8a34-f483950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0366 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5836e0bd-461c-4b54-afba-4448950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0367 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a044fae-c0b0-45d4-8f7e-75a9950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0368 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 5667e3ea-cec4-4a67-b7c0-f7a9950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0369 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 589327e5-227c-4236-a9b8-fafc950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0370 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 560994d3-73e8-4ae1-80e7-4c0c950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0371 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 542e4c9c-cadc-4f8f-bb11-6d13950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0372 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 566f4900-9da4-4ee7-b237-8a63950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0373 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 5b16dc9e-eb88-47b0-8ccd-fbae0acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0374 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 55c98ff2-f2fc-4284-8a34-f483950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0375 | dominio | alerta | limpio | 0 | MISP CIRCL, evento b2a90426-2dc0-4022-b51e-8be190ffb7e5, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0376 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 4dd5ab8b-f4dd-4d69-9873-745dd8196b94, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0377 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5ca71f6e-3ee8-4013-8a5f-4171950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0378 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59282a08-aec8-49e7-932a-45d3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0379 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58355b51-ce70-4549-84cf-6ba7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0380 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56e2a7d9-097c-4fae-9f76-4cac950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0381 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59281443-312c-4b77-aef7-447d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0382 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 566f4900-9da4-4ee7-b237-8a63950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0383 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58a8e2b1-1010-47bc-ad21-b98e0288426a, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0384 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a7cae-4748-4556-b20e-4644950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0385 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b6c44c2-e8cc-4c56-8eb9-4f0a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0386 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 57780118-b304-434e-b78f-478d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0387 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59cbb4ef-1310-4e85-8432-4879950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0388 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a0451b3-211c-45f2-ac24-403d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0389 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a6d56-c9d4-44a5-af47-4b68950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0390 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 98eb923a-6da8-4c63-87a0-a97a2eef3c98, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0391 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5742c663-8c20-4538-810c-4576950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0392 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56fb756e-0df4-40e4-9756-438e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0393 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59cd5875-aac8-4787-9757-46fa02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0394 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55355951-0354-4d8a-8148-1bf9950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0395 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 308d9f5c-4650-4548-9e2a-38a33a0a4c9a, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0396 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55fc725a-6828-4ffe-a197-4e6f950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0397 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5bbe09c9-9040-4415-bd25-45b7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0398 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 553ea363-7aa4-426b-8f54-ad70950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0399 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 561d8626-9214-404c-bc01-4b56950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0400 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5745b0f7-3af4-4b0f-aa89-456f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0401 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56e92123-fd6c-44cc-a842-42c0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0402 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55fc725a-6828-4ffe-a197-4e6f950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0403 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57d91d75-0f30-4939-b8dd-48fd950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0404 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 578399b0-5b4c-4ddd-b1ad-4a2d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0405 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57221ede-4084-4c2b-9463-4e1e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0406 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 34237efb-adf4-452b-a322-0cbed70c7b33, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0407 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5a0f0f64-4be0-4b9f-b6e3-5e08950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0408 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5898d6f2-7bd4-4dca-8f4a-4c6cfe92b726, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0409 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 566f49f8-1d78-4245-b80c-45b6950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0410 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5526b0e5-e2a4-45cd-abee-a5f5950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0411 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 588b3db6-d5d4-4e46-86d6-42b9950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0412 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59c56149-8ec4-4490-996e-df79950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0413 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57738bb1-bcc4-443e-a002-4590950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0414 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 5cd499b7-5584-4d95-864b-d56f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0415 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5cc023e7-9c7c-418e-b908-4d46950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0416 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a6f379d-3854-4457-949e-41bb950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0417 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b28113a-05b8-4913-8fdb-27410acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0418 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56e33b31-a500-454f-8256-435a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0419 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5cf90c6c-b2f8-4cd0-afbc-49c7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0420 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59259700-5778-40e2-9800-b458950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0421 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c18091d-d158-41aa-88c7-4692950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0422 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 589d81ee-0348-49fe-9b88-4c48950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0423 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ba873e-5c9c-4b00-9c3b-422d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0424 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5950fd6b-2b68-42c6-9855-47cc950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0425 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 28d7a5af-b0e2-40f0-8ead-6e140ff316d4, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0426 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b60b046-c0c8-49ce-aa97-437a02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0427 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58658c15-54ac-43c3-9beb-414502de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0428 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 563b1547-7c84-43ad-8e3a-8257950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0429 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c821ca-f2ac-43e7-a2e4-4470950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0430 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5a4c914e-c1b0-4d17-99d7-41c2950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0431 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57ee6fdf-1e58-4cbe-8de1-4287950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0432 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58b87da8-48a4-4d5a-aac4-6a4902de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0433 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 542e4c9c-cadc-4f8f-bb11-6d13950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0434 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 552e7e46-62f4-4908-9fd6-488f950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0435 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5e5da86d-bfec-4b9a-ae77-57540a0a020f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0436 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5e5da86d-bfec-4b9a-ae77-57540a0a020f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0437 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 578601ff-dbd8-49c2-b148-4870950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0438 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 561d8626-9214-404c-bc01-4b56950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0439 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a044f70-28a8-45a4-b350-cdab950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0440 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5774c987-1c30-4e78-a85d-c821950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0441 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59282a08-aec8-49e7-932a-45d3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0442 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55a8d7b5-9ab8-476f-982f-1e08950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0443 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 577265af-55ac-4489-98e9-041d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0444 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57b5adc4-9f48-4cb4-9a0b-4471950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0445 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5703b3c1-e6a4-421a-a394-440f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0446 | dominio | alerta | alerta | 45 | MISP CIRCL, evento a52a070a-6925-41ea-94d8-56f0d85dc268, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0447 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a5df567-ad8c-4649-ad06-480f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0448 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57d91d75-0f30-4939-b8dd-48fd950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0449 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5d1dc7d2-8c8c-40d8-9eb9-ba1d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0450 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 59fc621f-6728-41c4-9cf3-4561950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0451 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 577bcda2-5e64-43a9-9b1c-4609950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0452 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59c561be-c660-49d3-8193-e0c7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0453 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5894bd56-d458-489f-a692-41d102de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0454 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 582ab037-052c-483d-803c-4174950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0455 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5742a093-4190-414a-8a36-4c8d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0456 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5705186a-a7f0-4309-89be-5094950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0457 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 555de343-19c0-42e9-b793-ab11950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0458 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 594252f6-6d34-496a-9746-413f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0459 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 87e34242-cf13-466b-ad52-6e5feb07be4e, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0460 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5950fd85-deb8-4a7d-92c9-4ba8950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0461 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57cfbf0c-c790-4257-8b1e-06cc950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0462 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59a97b21-a924-4836-a5d8-4a86950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0463 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 580f62f3-271c-4ba1-8b07-4c0d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0464 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56266091-a774-467e-b0f8-4d9c950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0465 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a5724c6-5e20-4d61-9ccb-4191950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0466 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57b5c11a-d2a0-455f-b409-4851950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0467 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57b5a125-6cd0-4060-926d-4bf7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0468 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57608399-aa20-4d2c-b03d-4a69950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0469 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5bfd7696-5874-4de3-acf3-4478950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0470 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 565d5025-a6bc-4a5f-b19b-a175950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0471 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5614b358-9c54-4b33-96f6-742d950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0472 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56c44d9a-a738-4a22-9306-058c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0473 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a0066bf-f9bc-478a-afee-4410950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0474 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 578601ff-dbd8-49c2-b148-4870950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0475 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57e0c08d-4330-42c0-9c8f-4c8d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0476 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57153590-f73c-49fa-be4b-4737950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0477 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5ccadba6-6454-41dc-9a92-4fce950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0478 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 58fdc3f2-69b4-4aba-a5ec-4a2f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0479 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 596f5959-4fd4-4d5c-9878-46e3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0480 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5774c987-1c30-4e78-a85d-c821950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0481 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56d68f5a-adc8-4d6b-a688-5e5d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0482 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 592bd021-fd44-4594-938f-915b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0483 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 565d5025-a6bc-4a5f-b19b-a175950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0484 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59f0496f-bf44-4c69-826a-4aaa950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0485 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56240d98-a524-4386-8e43-8371950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0486 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a5df567-ad8c-4649-ad06-480f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0487 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57d8036b-cd24-431c-bfbf-4ff4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0488 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 1b2b6e15-3655-4648-afcb-c93214187736, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0489 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 555cacaa-4a44-43f0-909e-919a950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0490 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 591334cc-3b68-47fc-acc9-4763950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0491 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a99c5-79cc-411c-ac6d-3089950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0492 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5aec6eea-74a4-43f9-8910-498d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0493 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57bd9b3a-c354-481c-b414-424e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0494 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 196cf336-896a-4cc1-9aa9-3480ecd9cf27, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0495 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 577e3339-2418-48f2-ade0-034eac1064c3, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0496 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 591d566d-3ec0-4195-adb2-9f28950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0497 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57860f63-fe44-4b95-b8b2-4839950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0498 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c3f3eca-3ce8-4bb0-8f24-43c0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0499 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5942404e-7c54-4842-8599-4037950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0500 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a3bd321-a8a4-45a6-b246-445b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0501 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 594e5f0a-da78-4d3c-b9d4-4f8502de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0502 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 577265af-55ac-4489-98e9-041d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0503 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 5cd499b7-5584-4d95-864b-d56f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0504 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b7e9b01-107c-416d-a38d-18ee0acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0505 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56e95df6-ed08-469a-9a5d-4fc6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0506 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59c56149-8ec4-4490-996e-df79950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0507 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a015fbc-3218-4ec8-a4e5-4622950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0508 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 585251ea-ab8c-40bc-86e0-436b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0509 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 559f66e6-6e10-468f-9025-81c0950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0510 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 59b6a0c8-ed80-4d1a-8693-4551950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0511 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5bc60f40-929c-4fed-b93d-44e9950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0512 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55c279fc-e814-4915-96dd-4f19950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0513 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 2ec1f538-1915-4636-8b38-101cb1efce5e, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0514 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59d5fdbb-df78-497f-8037-4f11950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0515 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 57821cf6-9750-4857-9803-29fd02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0516 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 5a5724c6-5e20-4d61-9ccb-4191950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0517 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57b4b374-aa14-40c1-9518-4dde02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0518 | dominio | alerta | limpio | 0 | MISP CIRCL, evento f3eda2d3-840b-46ba-ac74-50b68a58b0fe, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0519 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5832c7f9-9148-4e20-8122-4f19950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0520 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57ea66db-7dd0-4c43-823f-4d2a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0521 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 578cde89-5064-4b29-96c5-45e6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0522 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57d8036b-cd24-431c-bfbf-4ff4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0523 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5cf90c6c-b2f8-4cd0-afbc-49c7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0524 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5637cc54-f260-4394-ba51-25ae950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0525 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5566bfdf-e550-4b40-8178-4b27950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0526 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c6cb1f-5d40-49cc-a24a-4cb2950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0527 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56e92123-fd6c-44cc-a842-42c0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0528 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58007f1d-7a4c-4887-ba33-c28b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0529 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5898d6f2-7bd4-4dca-8f4a-4c6cfe92b726, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0530 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5797c2d2-5784-4ab9-b5c7-4e98950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0531 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59f04995-3b8c-4cf0-b555-4b26950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0532 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 573cbe55-a890-42e3-8ce9-436802de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0533 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55749a9b-1880-4351-803c-47fc950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0534 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 599fc448-9ed0-46eb-89ae-93c2950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0535 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 0fadc113-6e22-4524-96b1-7b8fc98fa64c, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0536 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 591bfbca-a168-4ca0-b1d8-4c14950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0537 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5721bfc3-7090-4109-b492-453b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0538 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5797537b-6d80-4d28-ab2a-4d8a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0539 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c687e12-522c-41f4-a498-486d02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0540 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c821ca-f2ac-43e7-a2e4-4470950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0541 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5ccf3134-ea64-43c1-a356-f9f3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0542 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5c5331ac-c160-4a17-a34f-3da568f8e8cf, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0543 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 053f26a4-8fac-4733-a114-a6c0bdfd1e1c, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0544 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5ea0b0dc-45d0-4d5e-bed5-4271950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0545 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56122e52-72c0-4614-83ff-4d3c950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0546 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56313b33-93f0-426f-99ea-26bc950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0547 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5720bf21-9d4c-40b2-9088-45e6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0548 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57dab16c-f32c-4634-b9f1-1b70950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0549 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a5c7013-8bac-403e-859b-4101950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0550 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 21daf42e-7045-461c-8656-ff9894186820, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0551 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59c28fbc-4cb4-45fd-9323-4f64950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0552 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59dc90da-d970-4168-901d-45c3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0553 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 566f49f8-1d78-4245-b80c-45b6950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0554 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 573cbe55-a890-42e3-8ce9-436802de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0555 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b7d1f89-9148-4961-b56f-9168950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0556 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a42a0-7298-4e35-9443-4ed0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0557 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59a0220c-51e8-48f3-8812-8192950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0558 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 56313e11-daf8-474d-9dae-4050950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0559 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57cfbf0c-c790-4257-8b1e-06cc950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0560 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c7e29f1-3930-4e14-8f67-4b6f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0561 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58046227-00a0-47fb-a125-c025950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0562 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55473e1b-e828-4fe9-ba30-dd1b950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0563 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5900a0d3-4c08-4f82-a9ae-2c2f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0564 | dominio | alerta | limpio | 0 | MISP CIRCL, evento f3290493-8f74-4220-aa04-b83408e37a0c, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0565 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b716ba0-7ecc-4f64-a07c-d96d0acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0566 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 591d569d-3c2c-42fa-a2fb-c518950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0567 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55749a9b-1880-4351-803c-47fc950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0568 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58ecc62a-e5bc-406f-adc6-4b65950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0569 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5721bfc3-7090-4109-b492-453b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0570 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a42a0-7298-4e35-9443-4ed0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0571 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57b5a125-6cd0-4060-926d-4bf7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0572 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58a60ba3-3418-4578-99b2-75a202de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0573 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5af5a46d-52e8-4740-997c-56790acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0574 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5d160718-2d14-417a-b73d-4790950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0575 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56e2a7d9-097c-4fae-9f76-4cac950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0576 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55a8d7b5-9ab8-476f-982f-1e08950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0577 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5642582d-78dc-4e92-b42f-6d9d950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0578 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c6cb1f-5d40-49cc-a24a-4cb2950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0579 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a8d2377-208c-4330-908f-4818950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0580 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5784f9df-02ac-4e17-92bc-7e4502de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0581 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59c9fbf8-5908-4837-a5e7-4724950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0582 | dominio | alerta | alerta | 45 | MISP CIRCL, evento e7ba6328-3c18-4578-a7c2-96a151170246, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0583 | dominio | alerta | limpio | 0 | MISP CIRCL, evento e82f98b7-0734-44f9-99c4-1ac38805dbad, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0584 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a69ed26-44c8-423c-a8dc-4f7b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0585 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593fe37d-e2e4-49e7-9f18-5726950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0586 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57221ede-4084-4c2b-9463-4e1e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0587 | dominio | alerta | limpio | 0 | MISP CIRCL, evento fba1fa66-183d-4e82-bb89-78bfcb4d6e29, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0588 | dominio | alerta | limpio | 0 | MISP CIRCL, evento e0eaf6f2-a12c-4b31-9d19-f77faf1ea4c9, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0589 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b63f5e4-bf24-4f46-8340-48fc02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0590 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59f4a30d-fdf8-4617-b6ab-45df02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0591 | dominio | alerta | limpio | 10 | MISP CIRCL, evento fba1fa66-183d-4e82-bb89-78bfcb4d6e29, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0592 | dominio | alerta | limpio | 15 | MISP CIRCL, evento e7ba6328-3c18-4578-a7c2-96a151170246, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0593 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 552e7e46-62f4-4908-9fd6-488f950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0594 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5d498330-f574-4889-bcc9-c53c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0595 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57a05786-71b8-49a2-892e-32ec950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0596 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a04528f-44d8-40d0-bbcb-cd35950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0597 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57f74bd6-915c-43db-8a24-4d93950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0598 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a9e8885-2290-43d4-99bb-4cb3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0599 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59bfc43f-c1ac-4a3b-b271-4420950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0600 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57fdfd37-72a8-4308-a5e2-4b98950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0601 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5bf290ce-2df0-4d91-9e62-4cb6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0602 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58f14a17-4e68-433a-bac0-451a02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0603 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5915b22e-c3e8-4f13-9449-7f3fc0a80a8e, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0604 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57a89cb0-1a80-4f24-a85b-43d4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0605 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59d5e1fe-30f4-48ee-8b75-dabd950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0606 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 5b1a247e-2ca0-4132-9210-4b5c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0607 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 560c1c35-fd9c-4fb4-9a93-801b950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0608 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57153590-f73c-49fa-be4b-4737950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0609 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56b06135-452c-4b99-bd16-4981950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0610 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5d2cae34-7564-4049-b9c4-4ae902de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0611 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 59ca3ba5-b2b0-4473-b296-ff74950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0612 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5968d903-8e18-438e-8d33-4792950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0613 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 5b7d1f89-9148-4961-b56f-9168950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0614 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5721c2e4-05ec-4af3-9264-411b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0615 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5d9b516c-e5f0-4e7c-a958-5d8c0a019371, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0616 | dominio | alerta | limpio | 0 | MISP CIRCL, evento e6d2f7c9-c183-43c9-bd3c-3dcfbb34665c, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0617 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 556d5db3-e464-477f-96de-adf2950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0618 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 582ab1cc-31a4-48f2-a0a1-4966950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0619 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5bc60f40-929c-4fed-b93d-44e9950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0620 | dominio | alerta | limpio | 0 | MISP CIRCL, evento b2a90426-2dc0-4022-b51e-8be190ffb7e5, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0621 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59f0496f-bf44-4c69-826a-4aaa950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0622 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 56f92df0-24f0-4c6e-a297-6f2402de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0623 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c481c61-a718-4051-aacf-4f19950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0624 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a9e8885-2290-43d4-99bb-4cb3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0625 | dominio | alerta | limpio | 0 | MISP CIRCL, evento e0eaf6f2-a12c-4b31-9d19-f77faf1ea4c9, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0626 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59cd3b91-95a4-4efd-9334-4c5b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0627 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57b5c11a-d2a0-455f-b409-4851950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0628 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57dab16c-f32c-4634-b9f1-1b70950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0629 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 2ec1f538-1915-4636-8b38-101cb1efce5e, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0630 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59de12ce-625c-4b9a-95fb-fc5b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0631 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 591bfe00-bb40-4958-9c33-4b87950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0632 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593fe37d-e2e4-49e7-9f18-5726950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0633 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57f74bd6-915c-43db-8a24-4d93950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0634 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c4240d-f048-4702-9aed-800e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0635 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57da503b-ae50-4ae2-8f34-1890950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0636 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c00e9b7-50ac-4aa7-b893-4a63950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0637 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5720bf21-9d4c-40b2-9088-45e6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0638 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a045167-9e00-4562-95ea-4f67950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0639 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 574c3d9c-41dc-4af6-b99d-1d31950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0640 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 599fc448-9ed0-46eb-89ae-93c2950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0641 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5ccf3134-ea64-43c1-a356-f9f3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0642 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57ea66db-7dd0-4c43-823f-4d2a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0643 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a6f379d-3854-4457-949e-41bb950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0644 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56e9b21a-98fc-4d0e-ae29-4e53950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0645 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59148a67-8914-4b6e-bc54-419b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0646 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a044f31-7dec-4bf7-b031-cc6f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0647 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c7d398-3440-41b9-8339-4e1e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0648 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 58538c11-4694-47ba-a01c-4cfe02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0649 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 42e5a5d8-59d6-4075-9c9d-2d334b9d74e1, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0650 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c42744-662c-4f6e-bd21-7d2e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0651 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56313e11-daf8-474d-9dae-4050950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0652 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59c9fbf8-5908-4837-a5e7-4724950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0653 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5bfd7696-5874-4de3-acf3-4478950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0654 | dominio | alerta | limpio | 10 | MISP CIRCL, evento 56864321-e4c0-4a50-b7cf-1102ee4c2808, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0655 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c00e9b7-50ac-4aa7-b893-4a63950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0656 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5bec8d43-b990-4129-a9f4-45d08064ab0b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0657 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 589d81ee-0348-49fe-9b88-4c48950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0658 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59cbb4ef-1310-4e85-8432-4879950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0659 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55ed7c41-5a68-4307-8184-43bc950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0660 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5894f679-33c8-4642-8e51-8cd902de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0661 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ddbaf9-3874-405c-b2e7-4770950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0662 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57ceb5e1-bd08-4fbb-9967-4b68950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0663 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59d341f4-3ef0-4520-84dc-499c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0664 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 563b1547-7c84-43ad-8e3a-8257950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0665 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5d9b516c-e5f0-4e7c-a958-5d8c0a019371, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0666 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5dd6477f-5d64-4026-bb9f-4cff950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0667 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 9802116c-3ec3-4a8e-8b39-5c69b08df5ab, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0668 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 578e2285-12cc-4a15-b078-4b74950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0669 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57d15dca-ccd0-4e18-b2c5-e6b5950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0670 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b9162c3-90b4-423b-bd69-28330acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0671 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 551427fe-47ac-4247-93f0-c906950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0672 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56b06135-452c-4b99-bd16-4981950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0673 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5ad5bc00-d988-48bb-9293-2135950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0674 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5790e667-46bc-453e-bb78-44d0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0675 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c9b92ae-0428-46ef-9ced-4d47950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0676 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5773639a-f104-49a0-b26c-4228950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0677 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a69ed26-44c8-423c-a8dc-4f7b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0678 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57b5bfb6-f0d8-4a7e-b860-4ca6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0679 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 59a3bc82-f214-4bef-ab11-461b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0680 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 98eb923a-6da8-4c63-87a0-a97a2eef3c98, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0681 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a3bd321-a8a4-45a6-b246-445b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0682 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a0f0f64-4be0-4b9f-b6e3-5e08950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0683 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5cda6599-990c-4803-8c89-45e4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0684 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c7d69f-2d14-4235-ad06-4b13950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0685 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5797537b-6d80-4d28-ab2a-4d8a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0686 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ce3d6e-1884-4055-a07a-7894950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0687 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5bb61071-d0ac-4b8a-8bba-4dc8950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0688 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 59cab250-1480-406f-8e7a-4c7e02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0689 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 5b28113a-05b8-4913-8fdb-27410acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0690 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56e6c7d5-4240-4640-a214-4bef950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0691 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c7d69f-2d14-4235-ad06-4b13950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0692 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59bfc43f-c1ac-4a3b-b271-4420950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0693 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 174f7375-c811-4c4a-81e0-1d41582f340d, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0694 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57bc3c97-4468-4077-b757-8d97950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0695 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57bd9b3a-c354-481c-b414-424e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0696 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59a0220c-51e8-48f3-8812-8192950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0697 | dominio | alerta | limpio | 0 | MISP CIRCL, evento f0ef984c-2467-40aa-83c6-7c671a6379cb, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0698 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56f29500-187c-4051-a321-4aba950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0699 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 590dd2db-c431-4d97-9b0c-5d1f26ab24b8, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0700 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 0fadc113-6e22-4524-96b1-7b8fc98fa64c, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0701 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 8506c95a-f2da-48c2-a1e0-339db58b1ba7, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0702 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57874883-feb8-4538-9f4c-472c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0703 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57a89cb0-1a80-4f24-a85b-43d4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0704 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b23be2-f440-4083-85d5-4e35950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0705 | dominio | alerta | limpio | 10 | MISP CIRCL, evento 58d39c29-8244-4fcf-a48b-40db950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0706 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a05d1d7-5710-44c0-869f-4a52950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0707 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ce3d45-fc70-4852-bf6d-46e4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0708 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a3bc375-9994-4da9-81c8-4ae4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0709 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a5df98f-3ea4-4cd5-b1d5-47d5950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0710 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57482a58-58b0-42f8-bf2b-46b0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0711 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a3cc84d-2434-4ae6-8d76-c328950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0712 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a37ccac-13e4-4703-9487-4070950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0713 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a0451b3-211c-45f2-ac24-403d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0714 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57480ad9-8584-45c5-9a20-45d5950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0715 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a698fd0-f3dc-4e06-a580-4d34950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0716 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 57e634d4-4e48-4a7b-82de-46be950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0717 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 551e8745-ace0-461c-b9eb-ce36950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0718 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57ee144e-ad24-4175-ba0e-4943950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0719 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 555dcba2-bdd0-49d6-8c72-4e87950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0720 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59c56211-995c-4d44-90e7-4de1950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0721 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b43ce0c-47e8-476c-97d6-f56402de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0722 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 54932a3e-7284-4753-b95c-4e08950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0723 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59245845-a0f8-4198-af28-3ddc950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0724 | dominio | alerta | limpio | 8 | MISP CIRCL, evento 28d7a5af-b0e2-40f0-8ead-6e140ff316d4, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0725 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 560a3ca1-e110-476e-b730-4765950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0726 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 557e78b6-91ec-4123-87df-424f950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0727 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 55f5e10a-e830-4732-9b4f-30d0950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0728 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b608c59-6328-49e7-af04-22de0acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0729 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 588df693-0480-41bd-b8fd-4e9302de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0730 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a3cc84d-2434-4ae6-8d76-c328950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0731 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a26b513-1ffc-497b-8cac-c53a950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0732 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57fdfd37-72a8-4308-a5e2-4b98950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0733 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5da8181a-37f4-4da7-b1bb-4c54950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0734 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58538c11-4694-47ba-a01c-4cfe02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0735 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58355b51-ce70-4549-84cf-6ba7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0736 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 59934c13-6410-44a8-9ebe-47fe02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0737 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 557e78b6-91ec-4123-87df-424f950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0738 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5851355e-eb60-4bfb-8cea-6e01950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0739 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5968d8bc-9874-4fc2-ab64-4d7c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0740 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ea09e0-64fc-4b61-b894-4d56950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0741 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 54932a3e-7284-4753-b95c-4e08950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0742 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b310846-157c-46d7-8141-89f00acd0835, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0743 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59db5cbe-a944-425b-b60a-473b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0744 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 55fff330-003c-4c9b-96ed-44b7950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0745 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59b23be2-f440-4083-85d5-4e35950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0746 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a4c917d-b144-44cc-b046-4e53950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0747 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 582ab1cc-31a4-48f2-a0a1-4966950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0748 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 593a418e-68ac-4876-b1e6-48be950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0749 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a39216d-e93c-4046-8ff5-bfd8950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0750 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5d1dc7d2-8c8c-40d8-9eb9-ba1d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0751 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5bb5d045-acf8-42ac-97ce-45c5950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0752 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 586cb1ff-6bcc-4029-88b0-4fa9950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0753 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56e962e9-ed10-48d8-b885-4bcd950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0754 | dominio | alerta | alerta | 30 | MISP CIRCL, evento 54ec3439-7154-48e4-ae1e-4c1c950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0755 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58b59c8c-faa8-4919-97cf-4af602de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0756 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59a1a900-0714-4bcc-be9f-447c02de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0757 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 596c6ae1-d4f0-4d84-8718-4a50950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0758 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a3bc375-9994-4da9-81c8-4ae4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0759 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5720accd-dd28-45f8-80e5-4605950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0760 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57482a58-58b0-42f8-bf2b-46b0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0761 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5bcdcd27-03e4-4118-9f82-46c3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0762 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ea09e0-64fc-4b61-b894-4d56950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0763 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 591bfe00-bb40-4958-9c33-4b87950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0764 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c8398d-2238-41df-bbc7-45b7950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0765 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5ad5bc00-d988-48bb-9293-2135950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0766 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59cd3b91-95a4-4efd-9334-4c5b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0767 | dominio | alerta | limpio | 0 | MISP CIRCL, evento e82f98b7-0734-44f9-99c4-1ac38805dbad, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0768 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a044f31-7dec-4bf7-b031-cc6f950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0769 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59ccca18-b2fc-4249-8c20-49fd950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0770 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57b5a6a6-334c-4a50-9e23-45b0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0771 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56fb756e-0df4-40e4-9756-438e950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0772 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5de6335d-e128-4bc0-87e2-4db4950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0773 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 174f7375-c811-4c4a-81e0-1d41582f340d, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0774 | dominio | alerta | limpio | 0 | MISP CIRCL, evento fb6f4727-4993-4cc0-a177-56e37a0eddde, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0775 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 58a60ba3-3418-4578-99b2-75a202de0b81, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0776 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5af150f7-bd58-4f06-9228-89a8950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0777 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 59b2544f-ada4-4fc3-9d6a-4165950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0778 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a9922cb-9c5c-4979-a78c-4fee950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0779 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57a88345-5254-4c97-954d-4ff8950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0780 | dominio | alerta | alerta | 25 | MISP CIRCL, evento 57da503b-ae50-4ae2-8f34-1890950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0781 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5790e667-46bc-453e-bb78-44d0950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0782 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 592bd021-fd44-4594-938f-915b950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0783 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 552bf030-0334-4134-af4a-4e9a950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0784 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 599fc9cd-7108-4567-9b01-4426950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0785 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c3862bd-cbb4-4373-854a-4507950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0786 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5935004a-eb44-4393-8e7b-4a86950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0787 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5937f449-62bc-460c-a4c6-4bb9950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0788 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5b27bbde-0ba0-4bd3-ad7d-469c950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0789 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5819948b-b170-4872-b8f6-5934950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0790 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5c481c61-a718-4051-aacf-4f19950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0791 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 3410ad13-ef34-48c9-bc6f-b1b111a30e06, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0792 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a5c7013-8bac-403e-859b-4101950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0793 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 57b5bfb6-f0d8-4a7e-b860-4ca6950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0794 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57c067b5-4cf0-480d-9409-496d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0795 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 5a044ec0-f460-4e39-921e-cda3950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0796 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 59245845-a0f8-4198-af28-3ddc950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0797 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 57d91b04-fabc-46fe-8d05-441d950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0798 | dominio | alerta | alerta | 60 | MISP CIRCL, evento 555dcba2-bdd0-49d6-8c72-4e87950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0799 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 56122e52-72c0-4614-83ff-4d3c950d210b, TLP:CLEAR/WHITE, atributo domain |
| MISPD-0800 | dominio | alerta | limpio | 15 | MISP CIRCL, evento 5b325da8-0434-48ad-8b27-48de950d210f, TLP:CLEAR/WHITE, atributo domain |
| MISPI-0001 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 6c6aa762-c302-46fd-b49c-b3fbf3f0eaa1, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0002 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5a0eb192-bf90-4995-9082-fb44950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0003 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 6c6aa762-c302-46fd-b49c-b3fbf3f0eaa1, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0004 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5720accd-dd28-45f8-80e5-4605950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0005 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57cec781-097c-4ed2-9dd0-7014950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0006 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 542e4c9c-cadc-4f8f-bb11-6d13950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0007 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 58658c15-54ac-43c3-9beb-414502de0b81, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0008 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5a7238f2-7ea4-499a-89f6-450b02de0b81, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0009 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5a0f0f64-4be0-4b9f-b6e3-5e08950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0010 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56ea88b3-03a8-4a60-8b73-4b59950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0011 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57cec781-097c-4ed2-9dd0-7014950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0012 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56e90a1a-fc94-4cfc-95c1-4435950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0013 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5e66200c-ad74-4768-b331-425a950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0014 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5e66200c-ad74-4768-b331-425a950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0015 | dominio | alerta | limpio | 0 | MISP CIRCL, evento 552e7e46-62f4-4908-9fd6-488f950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0016 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5aa7b639-62d8-46e6-be6c-4db8950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0017 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 55c7524c-e510-453a-93dc-c2c9950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0018 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 54dc65bf-37a4-45b5-abd2-a7c3950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0019 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 58658c15-54ac-43c3-9beb-414502de0b81, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0020 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5902e33b-5f04-44d9-8260-427e950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0021 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59bfc43f-c1ac-4a3b-b271-4420950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0022 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 560ad646-3e08-4331-87b2-cfb8950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0023 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56ea88b3-03a8-4a60-8b73-4b59950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0024 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 580f62f3-271c-4ba1-8b07-4c0d950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0025 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5617efa2-569c-44f0-83d4-4d3d950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0026 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 54dc65bf-37a4-45b5-abd2-a7c3950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0027 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5d52daab-6db4-45f1-9fdf-45fc950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0028 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5a044f70-28a8-45a4-b350-cdab950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0029 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5c5b1d6e-d824-4fbe-969b-3aea950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0030 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 560ad646-3e08-4331-87b2-cfb8950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0031 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56eac220-9900-4d35-bb22-461b950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0032 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59b7f2a6-e0bc-431c-af2f-4b18950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0033 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5ce1619d-beec-42e3-93f5-4742950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0034 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59934414-7a54-4169-9f19-4ebd02de0b81, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0035 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57b5a125-6cd0-4060-926d-4bf7950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0036 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 55dc126c-1580-44c0-a6bd-44ba950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0037 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 542e4c9c-cadc-4f8f-bb11-6d13950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0038 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5aa7b639-62d8-46e6-be6c-4db8950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0039 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 582448cc-8644-4ca1-81df-4b86950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0040 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 570f47a0-ee58-4aa8-ac55-96e4950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0041 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59ccca18-b2fc-4249-8c20-49fd950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0042 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5e70a28a-d97c-47f6-a229-40990a0a020f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0043 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 582448cc-8644-4ca1-81df-4b86950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0044 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 566f4900-9da4-4ee7-b237-8a63950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0045 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5e9f7d98-9fc0-4e7b-9d54-41a4950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0046 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5742c663-8c20-4538-810c-4576950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0047 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5e54ef58-004c-4acd-b0d6-967a950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0048 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5cea377f-d36c-48cf-bd54-31ea950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0049 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56e029d7-6afc-4654-a6a7-40bb950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0050 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5ce1619d-beec-42e3-93f5-4742950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0051 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5af5a46d-52e8-4740-997c-56790acd0835, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0052 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 546bc3e8-d498-4e0c-b169-f2ea950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0053 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5720accd-dd28-45f8-80e5-4605950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0054 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 570f47a0-ee58-4aa8-ac55-96e4950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0055 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59f889d2-b1a4-44f9-a31e-256c950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0056 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5ea98601-c03c-4025-a31b-4171950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0057 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5744128d-ede0-41a8-8497-41f0950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0058 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 55c902ef-1910-4904-8cee-41cc950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0059 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57153590-f73c-49fa-be4b-4737950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0060 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 571f489a-26e4-403c-948f-4aff950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0061 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 578e2285-12cc-4a15-b078-4b74950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0062 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56e90a1a-fc94-4cfc-95c1-4435950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0063 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56e95df6-ed08-469a-9a5d-4fc6950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0064 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 55c902ef-1910-4904-8cee-41cc950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0065 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 54c60f43-b084-453a-a162-4e08950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0066 | dominio | alerta | alerta | 20 | MISP CIRCL, evento b7442e69-a1d6-419f-b085-c329343a9a20, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0067 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 555de343-19c0-42e9-b793-ab11950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0068 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 55eecc81-b630-4157-b757-e538950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0069 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5d5fb3ac-ae54-42d3-9fe7-4d65950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0070 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5e54ef58-004c-4acd-b0d6-967a950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0071 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5614b57d-0f58-4c26-ad03-6aac950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0072 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5a0d5bf4-99c8-4f15-9879-22b1950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0073 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5deea6f2-568c-4fe3-a457-0d230a0a019b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0074 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5bb5d045-acf8-42ac-97ce-45c5950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0075 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59934414-7a54-4169-9f19-4ebd02de0b81, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0076 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57bd7251-390c-4ee2-accd-4f69950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0077 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59318aac-4e04-4616-9682-43ff950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0078 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56e6db41-00d0-4734-b3a9-4bde950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0079 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57d2cf18-fa64-4a18-978e-4b6e950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0080 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56e6910e-9cdc-4c9a-8ece-4531950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0081 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57cebd3b-3b9c-4f70-95ff-414d950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0082 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57da503b-ae50-4ae2-8f34-1890950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0083 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5bb5d045-acf8-42ac-97ce-45c5950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0084 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 55d341da-f5d4-47a4-9095-467a950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0085 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5d832991-f5e4-4623-945f-4bf6950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0086 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57174526-23d8-4895-8c08-4ed1950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0087 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59b7f2a6-e0bc-431c-af2f-4b18950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0088 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 571f489a-26e4-403c-948f-4aff950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0089 | dominio | alerta | alerta | 20 | MISP CIRCL, evento d353f73e-4c80-4cc8-84c1-940b4899df95, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0090 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5e27f3d8-e238-4290-8b2c-422e950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0091 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57b586d3-6c68-4343-9d27-46f3950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0092 | dominio | alerta | alerta | 20 | MISP CIRCL, evento d353f73e-4c80-4cc8-84c1-940b4899df95, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0093 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5991e185-1808-4a0a-8df5-c44402de0b81, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0094 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 593a7cae-4748-4556-b20e-4644950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0095 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57f64039-dec0-4c41-b2eb-42e7950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0096 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5705186a-a7f0-4309-89be-5094950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0097 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5ea98601-c03c-4025-a31b-4171950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0098 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5e30d3b9-b330-44ac-8104-97af950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0099 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 58f0bb56-ce80-4f18-88b6-4577950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0100 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 24fdf645-bb7c-4e69-95b7-d3f64446ea04, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0101 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 594a23b3-e954-44cd-98d7-4e2a950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0102 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56e6db41-00d0-4734-b3a9-4bde950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0103 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 042a4478-fe19-4ed0-a309-b96da3542a95, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0104 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57721299-5610-4220-97b0-4329950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0105 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5b1e79b9-cf9c-4072-b420-4be0950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0106 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5d13ce08-14f8-414c-a7d2-4cee02de0b81, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0107 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 54c60f43-b084-453a-a162-4e08950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0108 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 62167543-c4e0-4f39-a23e-c09f0abe1822, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0109 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59b657a9-22b4-4223-a908-fc5a950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0110 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57469dce-e55c-4edc-8e0b-43a6950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0111 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 574ed4d9-83c0-4422-a492-423e950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0112 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 54932a3e-7284-4753-b95c-4e08950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0113 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5614b57d-0f58-4c26-ad03-6aac950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0114 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59b2b3c1-f0e0-4c07-9577-7f0b950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0115 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57b320b4-4e08-44aa-89b9-428a950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0116 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57c067b5-4cf0-480d-9409-496d950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0117 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 546bc3e8-d498-4e0c-b169-f2ea950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0118 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 555ddeca-3ecc-40e3-9ebd-177c950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0119 | dominio | alerta | alerta | 20 | MISP CIRCL, evento d4766c50-0269-4cda-acea-850ea4fdb198, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0120 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 580f62f3-271c-4ba1-8b07-4c0d950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0121 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57b58ade-2da0-4f50-98b3-4846950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0122 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59ad5d34-5dc0-46fb-8ecf-47a9950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0123 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5a0ac036-6fbc-4855-83af-422b950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0124 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5a0d5bf4-99c8-4f15-9879-22b1950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0125 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56e6910e-9cdc-4c9a-8ece-4531950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0126 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57480ad9-8584-45c5-9a20-45d5950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0127 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 54ec3439-7154-48e4-ae1e-4c1c950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0128 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 053f26a4-8fac-4733-a114-a6c0bdfd1e1c, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0129 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 592c3a88-9578-4f8a-8540-4fa5950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0130 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57860f63-fe44-4b95-b8b2-4839950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0131 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5ebd9f11-4628-4dc2-abaf-4d54950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0132 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 1b2b6e15-3655-4648-afcb-c93214187736, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0133 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5af2a95d-762c-4692-9843-4ab3950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0134 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57480ad9-8584-45c5-9a20-45d5950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0135 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5d108ff9-9c70-4fbe-932d-acd8950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0136 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 18c55588-626c-4e78-8840-45f9014d195c, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0137 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 2e457924-be17-4e88-9bbd-53976a179d64, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0138 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5a0eb192-bf90-4995-9082-fb44950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0139 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 62167543-c4e0-4f39-a23e-c09f0abe1822, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0140 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5deea6f2-568c-4fe3-a457-0d230a0a019b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0141 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57a8a2e8-6054-46ef-bab9-418e950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0142 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 55c279fc-e814-4915-96dd-4f19950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0143 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 58ab3fb6-6c3c-49e3-8294-b3f202de0b81, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0144 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5744128d-ede0-41a8-8497-41f0950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0145 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 69399bdb-b06e-4f2f-b904-0096fa4e7717, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0146 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57cebd3b-3b9c-4f70-95ff-414d950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0147 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5773b18a-9710-4337-ae4c-4014950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0148 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 571bd702-031c-400b-a851-43ce02de0b81, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0149 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5a0451b3-211c-45f2-ac24-403d950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0150 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 593a42a0-7298-4e35-9443-4ed0950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0151 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57ee18f8-a0c4-433a-b4fa-4e72950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0152 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56e962e9-ed10-48d8-b885-4bcd950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0153 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5b3e4d3d-0644-43ef-9ebd-30cd0acd0835, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0154 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56e92123-fd6c-44cc-a842-42c0950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0155 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56e029d7-6afc-4654-a6a7-40bb950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0156 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5a698fd0-f3dc-4e06-a580-4d34950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0157 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 55c279fc-e814-4915-96dd-4f19950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0158 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59ccca18-b2fc-4249-8c20-49fd950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0159 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5d9afc7d-4f88-4174-a116-4830950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0160 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 599fc448-9ed0-46eb-89ae-93c2950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0161 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 596f5959-4fd4-4d5c-9878-46e3950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0162 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59f87123-2624-486b-92c9-4f14950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0163 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59ba873e-5c9c-4b00-9c3b-422d950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0164 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 593a42a0-7298-4e35-9443-4ed0950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0165 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 574ed4d9-83c0-4422-a492-423e950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0166 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 55d341da-f5d4-47a4-9095-467a950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0167 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5950fd85-deb8-4a7d-92c9-4ba8950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0168 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5a69ed26-44c8-423c-a8dc-4f7b950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0169 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5819948b-b170-4872-b8f6-5934950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0170 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 581c63d3-9c2b-4af0-994c-c73cf9d2e895, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0171 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59c28f3a-fb10-480b-92df-4d79950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0172 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5adeed17-3124-41c1-91b9-4a97950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0173 | dominio | alerta | alerta | 20 | MISP CIRCL, evento d4766c50-0269-4cda-acea-850ea4fdb198, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0174 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5721bfc3-7090-4109-b492-453b950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0175 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57a89cb0-1a80-4f24-a85b-43d4950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0176 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59f87123-2624-486b-92c9-4f14950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0177 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56e986fb-08c0-442c-a3f3-5390950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0178 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5da8181a-37f4-4da7-b1bb-4c54950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0179 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5e9f7d98-9fc0-4e7b-9d54-41a4950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0180 | dominio | alerta | alerta | 20 | MISP CIRCL, evento d9da16a2-8444-45cb-8bb4-d27abf23a261, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0181 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 581c63d3-9c2b-4af0-994c-c73cf9d2e895, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0182 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 55fa6843-4594-454d-bc79-4b0c950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0183 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5b337e5f-4810-4cbe-bb0e-4b79950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0184 | dominio | alerta | alerta | 20 | MISP CIRCL, evento a9f67dbb-ba26-4635-be1d-0780bc140897, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0185 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 57860f63-fe44-4b95-b8b2-4839950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0186 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59ba873e-5c9c-4b00-9c3b-422d950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0187 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5981a635-1198-404e-99e3-4fad02de0b81, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0188 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59f889d2-b1a4-44f9-a31e-256c950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0189 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5847c9b1-9114-4e0c-afe8-d9c6950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0190 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 08af4546-b6e5-4cdc-ab0f-d5290dec8307, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0191 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 58ab3fb6-6c3c-49e3-8294-b3f202de0b81, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0192 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59d5fdbb-df78-497f-8037-4f11950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0193 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 59d341f4-3ef0-4520-84dc-499c950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0194 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 591bfbca-a168-4ca0-b1d8-4c14950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0195 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56d68f5a-adc8-4d6b-a688-5e5d950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0196 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5847c9b1-9114-4e0c-afe8-d9c6950d210f, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0197 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 559e36b0-e924-4c3d-b7a0-4a74950d210b, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0198 | dominio | alerta | alerta | 20 | MISP CIRCL, evento c5077ce0-6f6a-4f1a-b5b8-18c087806d07, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0199 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 5b0d929e-4c6c-438a-9fe5-78130acd0835, TLP:CLEAR/WHITE, atributo ip |
| MISPI-0200 | dominio | alerta | alerta | 20 | MISP CIRCL, evento 56de9384-a9ac-42fe-9b69-49d1950d210f, TLP:CLEAR/WHITE, atributo ip |

## Cómo leer estas cifras

- Las etiquetas se fijaron antes de ejecutar los analizadores, pero las etiquetas las escribió el mismo proyecto. Mide coherencia con las reglas documentadas, no precisión frente al mundo real.
- La regla L14 (borrado recursivo de directorios del sistema) se añadió después de que el caso CMD-03 fallara. Por eso la cifra del módulo sandbox no es una medición independiente.
- Los casos MAIL-03 y FW-05 siguen fallando a propósito: no se cambiaron umbrales para ajustar cifras a las etiquetas. Son decisiones de diseño pendientes de revisión humana.
- Comandos (origen: redactados por el proyecto): la regla de alerta del sandbox es "coincide cualquier regla", así que un solo punto basta. CM-BEN-08 (ipconfig /all) es un falso positivo con esa regla. No se cambió la regla para no ajustar cifras.
- Firewall sintético: FWA-05 y FWA-06 son decisiones de diseño. Un barrido de 22 destinos (15 puntos) y 120 denegaciones (10 puntos) quedan bajo el umbral 20. La etiqueta es de la documentación, no del analizador.
- Firewall sintético: los casos de frontera (29 y 30 repeticiones; 40 MB frente a 60 MB) prueban la implementación del umbral. No miden su calidad en tráfico real.
- Tranco (dominios populares, benignos): 26 de 1.000 se marcan como alerta, por la regla de marca. Los casos son dominios de Google, Amazon, Microsoft y Apple que la lista de dueños no incluye (p. ej. googlevideo.com, amazon-adsystem.com). Se dejan como limitación medida: añadir dueños a la lista para bajar la cifra sería ajustarse al propio test.
- Corrección de un error: el dominio raíz de sufijos de dos niveles (amazon.co.uk) se calculaba mal. Ya está corregido, y por eso el número de falsos positivos bajó de 33 a 26.
- MISP CIRCL OSINT (origen externo, solo maliciosos): el analizador de URL detecta 255 de 1.000 (26%). Esta es la cifra más importante del archivo: la app avisa de forma muy limitada sobre URL reales de campañas de malware. Las URL no contienen señales estructurales suficientes (dominios recién registrados, reputación, contenido) que el analizador no consulta. Se reporta aparte del total y no se ajusta. Las URL de feed se analizan solo como texto; no se visitan.
- Un corpus externo con etiquetas de terceros sigue siendo el siguiente paso para una medición independiente. MeAJOR se descartó: sin licencia, sin conteos por clase y sin enlace de descarga.

## Discrepancias

- MAIL-03: esperado alerta, obtenido limpio
- FW-05: esperado alerta, obtenido limpio
- CM-BEN-08: esperado limpio, obtenido alerta
- FWA-05: esperado alerta, obtenido limpio
- FWA-06: esperado alerta, obtenido limpio
- TR-0023: esperado limpio, obtenido alerta
- TR-0024: esperado limpio, obtenido alerta
- TR-0037: esperado limpio, obtenido alerta
- TR-0043: esperado limpio, obtenido alerta
- TR-0052: esperado limpio, obtenido alerta
- TR-0069: esperado limpio, obtenido alerta
- TR-0078: esperado limpio, obtenido alerta
- TR-0144: esperado limpio, obtenido alerta
- TR-0175: esperado limpio, obtenido alerta
- TR-0187: esperado limpio, obtenido alerta
- TR-0223: esperado limpio, obtenido alerta
- TR-0225: esperado limpio, obtenido alerta
- TR-0243: esperado limpio, obtenido alerta
- TR-0253: esperado limpio, obtenido alerta
- TR-0274: esperado limpio, obtenido alerta
- TR-0289: esperado limpio, obtenido alerta
- TR-0309: esperado limpio, obtenido alerta
- TR-0384: esperado limpio, obtenido alerta
- TR-0389: esperado limpio, obtenido alerta
- TR-0492: esperado limpio, obtenido alerta
- TR-0521: esperado limpio, obtenido alerta
- TR-0767: esperado limpio, obtenido alerta
- TR-0773: esperado limpio, obtenido alerta
- TR-0861: esperado limpio, obtenido alerta
- TR-0889: esperado limpio, obtenido alerta
- TR-0992: esperado limpio, obtenido alerta
- TRD-0023: esperado limpio, obtenido alerta
- TRD-0024: esperado limpio, obtenido alerta
- TRD-0037: esperado limpio, obtenido alerta
- TRD-0043: esperado limpio, obtenido alerta
- TRD-0052: esperado limpio, obtenido alerta
- TRD-0069: esperado limpio, obtenido alerta
- TRD-0078: esperado limpio, obtenido alerta
- TRD-0144: esperado limpio, obtenido alerta
- TRD-0175: esperado limpio, obtenido alerta
- TRD-0187: esperado limpio, obtenido alerta
- TRD-0223: esperado limpio, obtenido alerta
- TRD-0225: esperado limpio, obtenido alerta
- TRD-0243: esperado limpio, obtenido alerta
- TRD-0253: esperado limpio, obtenido alerta
- TRD-0274: esperado limpio, obtenido alerta
- TRD-0289: esperado limpio, obtenido alerta
- TRD-0309: esperado limpio, obtenido alerta
- TRD-0384: esperado limpio, obtenido alerta
- TRD-0389: esperado limpio, obtenido alerta
- TRD-0492: esperado limpio, obtenido alerta
- TRD-0521: esperado limpio, obtenido alerta
- TRD-0767: esperado limpio, obtenido alerta
- TRD-0773: esperado limpio, obtenido alerta
- TRD-0861: esperado limpio, obtenido alerta
- TRD-0889: esperado limpio, obtenido alerta
- TRD-0992: esperado limpio, obtenido alerta
- IPB-01: esperado limpio, obtenido alerta
- IPB-02: esperado limpio, obtenido alerta
- IPB-03: esperado limpio, obtenido alerta
- IPB-04: esperado limpio, obtenido alerta
- MISP-0001: esperado alerta, obtenido limpio
- MISP-0002: esperado alerta, obtenido limpio
- MISP-0003: esperado alerta, obtenido limpio
- MISP-0004: esperado alerta, obtenido limpio
- MISP-0005: esperado alerta, obtenido limpio
- MISP-0007: esperado alerta, obtenido limpio
- MISP-0008: esperado alerta, obtenido limpio
- MISP-0009: esperado alerta, obtenido limpio
- MISP-0010: esperado alerta, obtenido limpio
- MISP-0011: esperado alerta, obtenido limpio
- MISP-0012: esperado alerta, obtenido limpio
- MISP-0013: esperado alerta, obtenido limpio
- MISP-0014: esperado alerta, obtenido limpio
- MISP-0015: esperado alerta, obtenido limpio
- MISP-0016: esperado alerta, obtenido limpio
- MISP-0017: esperado alerta, obtenido limpio
- MISP-0018: esperado alerta, obtenido limpio
- MISP-0020: esperado alerta, obtenido limpio
- MISP-0021: esperado alerta, obtenido limpio
- MISP-0022: esperado alerta, obtenido limpio
- MISP-0024: esperado alerta, obtenido limpio
- MISP-0025: esperado alerta, obtenido limpio
- MISP-0026: esperado alerta, obtenido limpio
- MISP-0028: esperado alerta, obtenido limpio
- MISP-0029: esperado alerta, obtenido limpio
- MISP-0031: esperado alerta, obtenido limpio
- MISP-0032: esperado alerta, obtenido limpio
- MISP-0033: esperado alerta, obtenido limpio
- MISP-0034: esperado alerta, obtenido limpio
- MISP-0035: esperado alerta, obtenido limpio
- MISP-0036: esperado alerta, obtenido limpio
- MISP-0037: esperado alerta, obtenido limpio
- MISP-0038: esperado alerta, obtenido limpio
- MISP-0039: esperado alerta, obtenido limpio
- MISP-0040: esperado alerta, obtenido limpio
- MISP-0041: esperado alerta, obtenido limpio
- MISP-0043: esperado alerta, obtenido limpio
- MISP-0044: esperado alerta, obtenido limpio
- MISP-0046: esperado alerta, obtenido limpio
- MISP-0047: esperado alerta, obtenido limpio
- MISP-0048: esperado alerta, obtenido limpio
- MISP-0049: esperado alerta, obtenido limpio
- MISP-0050: esperado alerta, obtenido limpio
- MISP-0051: esperado alerta, obtenido limpio
- MISP-0052: esperado alerta, obtenido limpio
- MISP-0053: esperado alerta, obtenido limpio
- MISP-0055: esperado alerta, obtenido limpio
- MISP-0056: esperado alerta, obtenido limpio
- MISP-0057: esperado alerta, obtenido limpio
- MISP-0059: esperado alerta, obtenido limpio
- MISP-0060: esperado alerta, obtenido limpio
- MISP-0061: esperado alerta, obtenido limpio
- MISP-0062: esperado alerta, obtenido limpio
- MISP-0063: esperado alerta, obtenido limpio
- MISP-0064: esperado alerta, obtenido limpio
- MISP-0065: esperado alerta, obtenido limpio
- MISP-0067: esperado alerta, obtenido limpio
- MISP-0068: esperado alerta, obtenido limpio
- MISP-0069: esperado alerta, obtenido limpio
- MISP-0070: esperado alerta, obtenido limpio
- MISP-0072: esperado alerta, obtenido limpio
- MISP-0074: esperado alerta, obtenido limpio
- MISP-0075: esperado alerta, obtenido limpio
- MISP-0076: esperado alerta, obtenido limpio
- MISP-0077: esperado alerta, obtenido limpio
- MISP-0078: esperado alerta, obtenido limpio
- MISP-0079: esperado alerta, obtenido limpio
- MISP-0080: esperado alerta, obtenido limpio
- MISP-0081: esperado alerta, obtenido limpio
- MISP-0082: esperado alerta, obtenido limpio
- MISP-0083: esperado alerta, obtenido limpio
- MISP-0084: esperado alerta, obtenido limpio
- MISP-0086: esperado alerta, obtenido limpio
- MISP-0087: esperado alerta, obtenido limpio
- MISP-0088: esperado alerta, obtenido limpio
- MISP-0089: esperado alerta, obtenido limpio
- MISP-0091: esperado alerta, obtenido limpio
- MISP-0092: esperado alerta, obtenido limpio
- MISP-0093: esperado alerta, obtenido limpio
- MISP-0094: esperado alerta, obtenido limpio
- MISP-0095: esperado alerta, obtenido limpio
- MISP-0096: esperado alerta, obtenido limpio
- MISP-0097: esperado alerta, obtenido limpio
- MISP-0099: esperado alerta, obtenido limpio
- MISP-0101: esperado alerta, obtenido limpio
- MISP-0102: esperado alerta, obtenido limpio
- MISP-0103: esperado alerta, obtenido limpio
- MISP-0105: esperado alerta, obtenido limpio
- MISP-0106: esperado alerta, obtenido limpio
- MISP-0107: esperado alerta, obtenido limpio
- MISP-0108: esperado alerta, obtenido limpio
- MISP-0109: esperado alerta, obtenido limpio
- MISP-0110: esperado alerta, obtenido limpio
- MISP-0111: esperado alerta, obtenido limpio
- MISP-0112: esperado alerta, obtenido limpio
- MISP-0114: esperado alerta, obtenido limpio
- MISP-0115: esperado alerta, obtenido limpio
- MISP-0116: esperado alerta, obtenido limpio
- MISP-0118: esperado alerta, obtenido limpio
- MISP-0119: esperado alerta, obtenido limpio
- MISP-0120: esperado alerta, obtenido limpio
- MISP-0121: esperado alerta, obtenido limpio
- MISP-0122: esperado alerta, obtenido limpio
- MISP-0123: esperado alerta, obtenido limpio
- MISP-0124: esperado alerta, obtenido limpio
- MISP-0125: esperado alerta, obtenido limpio
- MISP-0126: esperado alerta, obtenido limpio
- MISP-0127: esperado alerta, obtenido limpio
- MISP-0128: esperado alerta, obtenido limpio
- MISP-0129: esperado alerta, obtenido limpio
- MISP-0130: esperado alerta, obtenido limpio
- MISP-0131: esperado alerta, obtenido limpio
- MISP-0132: esperado alerta, obtenido limpio
- MISP-0134: esperado alerta, obtenido limpio
- MISP-0135: esperado alerta, obtenido limpio
- MISP-0137: esperado alerta, obtenido limpio
- MISP-0138: esperado alerta, obtenido limpio
- MISP-0140: esperado alerta, obtenido limpio
- MISP-0141: esperado alerta, obtenido limpio
- MISP-0142: esperado alerta, obtenido limpio
- MISP-0143: esperado alerta, obtenido limpio
- MISP-0145: esperado alerta, obtenido limpio
- MISP-0147: esperado alerta, obtenido limpio
- MISP-0149: esperado alerta, obtenido limpio
- MISP-0150: esperado alerta, obtenido limpio
- MISP-0151: esperado alerta, obtenido limpio
- MISP-0152: esperado alerta, obtenido limpio
- MISP-0153: esperado alerta, obtenido limpio
- MISP-0154: esperado alerta, obtenido limpio
- MISP-0155: esperado alerta, obtenido limpio
- MISP-0157: esperado alerta, obtenido limpio
- MISP-0158: esperado alerta, obtenido limpio
- MISP-0160: esperado alerta, obtenido limpio
- MISP-0162: esperado alerta, obtenido limpio
- MISP-0163: esperado alerta, obtenido limpio
- MISP-0164: esperado alerta, obtenido limpio
- MISP-0165: esperado alerta, obtenido limpio
- MISP-0166: esperado alerta, obtenido limpio
- MISP-0167: esperado alerta, obtenido limpio
- MISP-0168: esperado alerta, obtenido limpio
- MISP-0169: esperado alerta, obtenido limpio
- MISP-0170: esperado alerta, obtenido limpio
- MISP-0171: esperado alerta, obtenido limpio
- MISP-0172: esperado alerta, obtenido limpio
- MISP-0173: esperado alerta, obtenido limpio
- MISP-0174: esperado alerta, obtenido limpio
- MISP-0175: esperado alerta, obtenido limpio
- MISP-0176: esperado alerta, obtenido limpio
- MISP-0177: esperado alerta, obtenido limpio
- MISP-0178: esperado alerta, obtenido limpio
- MISP-0180: esperado alerta, obtenido limpio
- MISP-0181: esperado alerta, obtenido limpio
- MISP-0182: esperado alerta, obtenido limpio
- MISP-0183: esperado alerta, obtenido limpio
- MISP-0184: esperado alerta, obtenido limpio
- MISP-0185: esperado alerta, obtenido limpio
- MISP-0186: esperado alerta, obtenido limpio
- MISP-0187: esperado alerta, obtenido limpio
- MISP-0188: esperado alerta, obtenido limpio
- MISP-0189: esperado alerta, obtenido limpio
- MISP-0190: esperado alerta, obtenido limpio
- MISP-0191: esperado alerta, obtenido limpio
- MISP-0192: esperado alerta, obtenido limpio
- MISP-0193: esperado alerta, obtenido limpio
- MISP-0194: esperado alerta, obtenido limpio
- MISP-0195: esperado alerta, obtenido limpio
- MISP-0196: esperado alerta, obtenido limpio
- MISP-0197: esperado alerta, obtenido limpio
- MISP-0198: esperado alerta, obtenido limpio
- MISP-0199: esperado alerta, obtenido limpio
- MISP-0200: esperado alerta, obtenido limpio
- MISP-0201: esperado alerta, obtenido limpio
- MISP-0202: esperado alerta, obtenido limpio
- MISP-0203: esperado alerta, obtenido limpio
- MISP-0204: esperado alerta, obtenido limpio
- MISP-0206: esperado alerta, obtenido limpio
- MISP-0209: esperado alerta, obtenido limpio
- MISP-0210: esperado alerta, obtenido limpio
- MISP-0211: esperado alerta, obtenido limpio
- MISP-0212: esperado alerta, obtenido limpio
- MISP-0213: esperado alerta, obtenido limpio
- MISP-0214: esperado alerta, obtenido limpio
- MISP-0215: esperado alerta, obtenido limpio
- MISP-0216: esperado alerta, obtenido limpio
- MISP-0217: esperado alerta, obtenido limpio
- MISP-0218: esperado alerta, obtenido limpio
- MISP-0219: esperado alerta, obtenido limpio
- MISP-0220: esperado alerta, obtenido limpio
- MISP-0221: esperado alerta, obtenido limpio
- MISP-0222: esperado alerta, obtenido limpio
- MISP-0223: esperado alerta, obtenido limpio
- MISP-0224: esperado alerta, obtenido limpio
- MISP-0225: esperado alerta, obtenido limpio
- MISP-0226: esperado alerta, obtenido limpio
- MISP-0227: esperado alerta, obtenido limpio
- MISP-0228: esperado alerta, obtenido limpio
- MISP-0229: esperado alerta, obtenido limpio
- MISP-0230: esperado alerta, obtenido limpio
- MISP-0232: esperado alerta, obtenido limpio
- MISP-0234: esperado alerta, obtenido limpio
- MISP-0235: esperado alerta, obtenido limpio
- MISP-0238: esperado alerta, obtenido limpio
- MISP-0239: esperado alerta, obtenido limpio
- MISP-0240: esperado alerta, obtenido limpio
- MISP-0241: esperado alerta, obtenido limpio
- MISP-0242: esperado alerta, obtenido limpio
- MISP-0243: esperado alerta, obtenido limpio
- MISP-0245: esperado alerta, obtenido limpio
- MISP-0246: esperado alerta, obtenido limpio
- MISP-0247: esperado alerta, obtenido limpio
- MISP-0249: esperado alerta, obtenido limpio
- MISP-0250: esperado alerta, obtenido limpio
- MISP-0251: esperado alerta, obtenido limpio
- MISP-0253: esperado alerta, obtenido limpio
- MISP-0255: esperado alerta, obtenido limpio
- MISP-0256: esperado alerta, obtenido limpio
- MISP-0257: esperado alerta, obtenido limpio
- MISP-0258: esperado alerta, obtenido limpio
- MISP-0260: esperado alerta, obtenido limpio
- MISP-0261: esperado alerta, obtenido limpio
- MISP-0262: esperado alerta, obtenido limpio
- MISP-0263: esperado alerta, obtenido limpio
- MISP-0266: esperado alerta, obtenido limpio
- MISP-0267: esperado alerta, obtenido limpio
- MISP-0268: esperado alerta, obtenido limpio
- MISP-0269: esperado alerta, obtenido limpio
- MISP-0270: esperado alerta, obtenido limpio
- MISP-0271: esperado alerta, obtenido limpio
- MISP-0272: esperado alerta, obtenido limpio
- MISP-0273: esperado alerta, obtenido limpio
- MISP-0274: esperado alerta, obtenido limpio
- MISP-0275: esperado alerta, obtenido limpio
- MISP-0276: esperado alerta, obtenido limpio
- MISP-0279: esperado alerta, obtenido limpio
- MISP-0280: esperado alerta, obtenido limpio
- MISP-0281: esperado alerta, obtenido limpio
- MISP-0282: esperado alerta, obtenido limpio
- MISP-0283: esperado alerta, obtenido limpio
- MISP-0284: esperado alerta, obtenido limpio
- MISP-0285: esperado alerta, obtenido limpio
- MISP-0286: esperado alerta, obtenido limpio
- MISP-0289: esperado alerta, obtenido limpio
- MISP-0290: esperado alerta, obtenido limpio
- MISP-0291: esperado alerta, obtenido limpio
- MISP-0293: esperado alerta, obtenido limpio
- MISP-0294: esperado alerta, obtenido limpio
- MISP-0295: esperado alerta, obtenido limpio
- MISP-0298: esperado alerta, obtenido limpio
- MISP-0299: esperado alerta, obtenido limpio
- MISP-0300: esperado alerta, obtenido limpio
- MISP-0302: esperado alerta, obtenido limpio
- MISP-0303: esperado alerta, obtenido limpio
- MISP-0304: esperado alerta, obtenido limpio
- MISP-0305: esperado alerta, obtenido limpio
- MISP-0306: esperado alerta, obtenido limpio
- MISP-0307: esperado alerta, obtenido limpio
- MISP-0308: esperado alerta, obtenido limpio
- MISP-0310: esperado alerta, obtenido limpio
- MISP-0311: esperado alerta, obtenido limpio
- MISP-0312: esperado alerta, obtenido limpio
- MISP-0313: esperado alerta, obtenido limpio
- MISP-0314: esperado alerta, obtenido limpio
- MISP-0315: esperado alerta, obtenido limpio
- MISP-0316: esperado alerta, obtenido limpio
- MISP-0318: esperado alerta, obtenido limpio
- MISP-0320: esperado alerta, obtenido limpio
- MISP-0322: esperado alerta, obtenido limpio
- MISP-0323: esperado alerta, obtenido limpio
- MISP-0324: esperado alerta, obtenido limpio
- MISP-0325: esperado alerta, obtenido limpio
- MISP-0326: esperado alerta, obtenido limpio
- MISP-0327: esperado alerta, obtenido limpio
- MISP-0328: esperado alerta, obtenido limpio
- MISP-0329: esperado alerta, obtenido limpio
- MISP-0330: esperado alerta, obtenido limpio
- MISP-0332: esperado alerta, obtenido limpio
- MISP-0333: esperado alerta, obtenido limpio
- MISP-0334: esperado alerta, obtenido limpio
- MISP-0336: esperado alerta, obtenido limpio
- MISP-0337: esperado alerta, obtenido limpio
- MISP-0338: esperado alerta, obtenido limpio
- MISP-0339: esperado alerta, obtenido limpio
- MISP-0340: esperado alerta, obtenido limpio
- MISP-0341: esperado alerta, obtenido limpio
- MISP-0342: esperado alerta, obtenido limpio
- MISP-0344: esperado alerta, obtenido limpio
- MISP-0345: esperado alerta, obtenido limpio
- MISP-0346: esperado alerta, obtenido limpio
- MISP-0348: esperado alerta, obtenido limpio
- MISP-0350: esperado alerta, obtenido limpio
- MISP-0351: esperado alerta, obtenido limpio
- MISP-0352: esperado alerta, obtenido limpio
- MISP-0354: esperado alerta, obtenido limpio
- MISP-0355: esperado alerta, obtenido limpio
- MISP-0356: esperado alerta, obtenido limpio
- MISP-0357: esperado alerta, obtenido limpio
- MISP-0358: esperado alerta, obtenido limpio
- MISP-0359: esperado alerta, obtenido limpio
- MISP-0360: esperado alerta, obtenido limpio
- MISP-0361: esperado alerta, obtenido limpio
- MISP-0362: esperado alerta, obtenido limpio
- MISP-0363: esperado alerta, obtenido limpio
- MISP-0364: esperado alerta, obtenido limpio
- MISP-0365: esperado alerta, obtenido limpio
- MISP-0366: esperado alerta, obtenido limpio
- MISP-0367: esperado alerta, obtenido limpio
- MISP-0368: esperado alerta, obtenido limpio
- MISP-0369: esperado alerta, obtenido limpio
- MISP-0370: esperado alerta, obtenido limpio
- MISP-0371: esperado alerta, obtenido limpio
- MISP-0372: esperado alerta, obtenido limpio
- MISP-0373: esperado alerta, obtenido limpio
- MISP-0374: esperado alerta, obtenido limpio
- MISP-0375: esperado alerta, obtenido limpio
- MISP-0376: esperado alerta, obtenido limpio
- MISP-0378: esperado alerta, obtenido limpio
- MISP-0379: esperado alerta, obtenido limpio
- MISP-0380: esperado alerta, obtenido limpio
- MISP-0381: esperado alerta, obtenido limpio
- MISP-0382: esperado alerta, obtenido limpio
- MISP-0383: esperado alerta, obtenido limpio
- MISP-0384: esperado alerta, obtenido limpio
- MISP-0385: esperado alerta, obtenido limpio
- MISP-0386: esperado alerta, obtenido limpio
- MISP-0387: esperado alerta, obtenido limpio
- MISP-0388: esperado alerta, obtenido limpio
- MISP-0390: esperado alerta, obtenido limpio
- MISP-0391: esperado alerta, obtenido limpio
- MISP-0392: esperado alerta, obtenido limpio
- MISP-0393: esperado alerta, obtenido limpio
- MISP-0394: esperado alerta, obtenido limpio
- MISP-0395: esperado alerta, obtenido limpio
- MISP-0396: esperado alerta, obtenido limpio
- MISP-0397: esperado alerta, obtenido limpio
- MISP-0398: esperado alerta, obtenido limpio
- MISP-0400: esperado alerta, obtenido limpio
- MISP-0401: esperado alerta, obtenido limpio
- MISP-0402: esperado alerta, obtenido limpio
- MISP-0403: esperado alerta, obtenido limpio
- MISP-0405: esperado alerta, obtenido limpio
- MISP-0408: esperado alerta, obtenido limpio
- MISP-0409: esperado alerta, obtenido limpio
- MISP-0410: esperado alerta, obtenido limpio
- MISP-0412: esperado alerta, obtenido limpio
- MISP-0413: esperado alerta, obtenido limpio
- MISP-0414: esperado alerta, obtenido limpio
- MISP-0415: esperado alerta, obtenido limpio
- MISP-0418: esperado alerta, obtenido limpio
- MISP-0419: esperado alerta, obtenido limpio
- MISP-0420: esperado alerta, obtenido limpio
- MISP-0421: esperado alerta, obtenido limpio
- MISP-0422: esperado alerta, obtenido limpio
- MISP-0423: esperado alerta, obtenido limpio
- MISP-0426: esperado alerta, obtenido limpio
- MISP-0427: esperado alerta, obtenido limpio
- MISP-0428: esperado alerta, obtenido limpio
- MISP-0429: esperado alerta, obtenido limpio
- MISP-0432: esperado alerta, obtenido limpio
- MISP-0433: esperado alerta, obtenido limpio
- MISP-0434: esperado alerta, obtenido limpio
- MISP-0436: esperado alerta, obtenido limpio
- MISP-0437: esperado alerta, obtenido limpio
- MISP-0438: esperado alerta, obtenido limpio
- MISP-0442: esperado alerta, obtenido limpio
- MISP-0443: esperado alerta, obtenido limpio
- MISP-0444: esperado alerta, obtenido limpio
- MISP-0445: esperado alerta, obtenido limpio
- MISP-0447: esperado alerta, obtenido limpio
- MISP-0448: esperado alerta, obtenido limpio
- MISP-0449: esperado alerta, obtenido limpio
- MISP-0450: esperado alerta, obtenido limpio
- MISP-0451: esperado alerta, obtenido limpio
- MISP-0452: esperado alerta, obtenido limpio
- MISP-0453: esperado alerta, obtenido limpio
- MISP-0454: esperado alerta, obtenido limpio
- MISP-0455: esperado alerta, obtenido limpio
- MISP-0456: esperado alerta, obtenido limpio
- MISP-0457: esperado alerta, obtenido limpio
- MISP-0458: esperado alerta, obtenido limpio
- MISP-0459: esperado alerta, obtenido limpio
- MISP-0460: esperado alerta, obtenido limpio
- MISP-0462: esperado alerta, obtenido limpio
- MISP-0463: esperado alerta, obtenido limpio
- MISP-0464: esperado alerta, obtenido limpio
- MISP-0466: esperado alerta, obtenido limpio
- MISP-0467: esperado alerta, obtenido limpio
- MISP-0468: esperado alerta, obtenido limpio
- MISP-0470: esperado alerta, obtenido limpio
- MISP-0471: esperado alerta, obtenido limpio
- MISP-0472: esperado alerta, obtenido limpio
- MISP-0473: esperado alerta, obtenido limpio
- MISP-0475: esperado alerta, obtenido limpio
- MISP-0479: esperado alerta, obtenido limpio
- MISP-0480: esperado alerta, obtenido limpio
- MISP-0481: esperado alerta, obtenido limpio
- MISP-0482: esperado alerta, obtenido limpio
- MISP-0483: esperado alerta, obtenido limpio
- MISP-0484: esperado alerta, obtenido limpio
- MISP-0485: esperado alerta, obtenido limpio
- MISP-0486: esperado alerta, obtenido limpio
- MISP-0487: esperado alerta, obtenido limpio
- MISP-0488: esperado alerta, obtenido limpio
- MISP-0489: esperado alerta, obtenido limpio
- MISP-0490: esperado alerta, obtenido limpio
- MISP-0491: esperado alerta, obtenido limpio
- MISP-0492: esperado alerta, obtenido limpio
- MISP-0493: esperado alerta, obtenido limpio
- MISP-0494: esperado alerta, obtenido limpio
- MISP-0497: esperado alerta, obtenido limpio
- MISP-0498: esperado alerta, obtenido limpio
- MISP-0500: esperado alerta, obtenido limpio
- MISP-0502: esperado alerta, obtenido limpio
- MISP-0503: esperado alerta, obtenido limpio
- MISP-0504: esperado alerta, obtenido limpio
- MISP-0505: esperado alerta, obtenido limpio
- MISP-0506: esperado alerta, obtenido limpio
- MISP-0507: esperado alerta, obtenido limpio
- MISP-0509: esperado alerta, obtenido limpio
- MISP-0511: esperado alerta, obtenido limpio
- MISP-0512: esperado alerta, obtenido limpio
- MISP-0513: esperado alerta, obtenido limpio
- MISP-0514: esperado alerta, obtenido limpio
- MISP-0515: esperado alerta, obtenido limpio
- MISP-0516: esperado alerta, obtenido limpio
- MISP-0517: esperado alerta, obtenido limpio
- MISP-0519: esperado alerta, obtenido limpio
- MISP-0520: esperado alerta, obtenido limpio
- MISP-0521: esperado alerta, obtenido limpio
- MISP-0522: esperado alerta, obtenido limpio
- MISP-0523: esperado alerta, obtenido limpio
- MISP-0524: esperado alerta, obtenido limpio
- MISP-0526: esperado alerta, obtenido limpio
- MISP-0527: esperado alerta, obtenido limpio
- MISP-0528: esperado alerta, obtenido limpio
- MISP-0529: esperado alerta, obtenido limpio
- MISP-0530: esperado alerta, obtenido limpio
- MISP-0531: esperado alerta, obtenido limpio
- MISP-0532: esperado alerta, obtenido limpio
- MISP-0533: esperado alerta, obtenido limpio
- MISP-0534: esperado alerta, obtenido limpio
- MISP-0535: esperado alerta, obtenido limpio
- MISP-0537: esperado alerta, obtenido limpio
- MISP-0539: esperado alerta, obtenido limpio
- MISP-0540: esperado alerta, obtenido limpio
- MISP-0541: esperado alerta, obtenido limpio
- MISP-0542: esperado alerta, obtenido limpio
- MISP-0543: esperado alerta, obtenido limpio
- MISP-0544: esperado alerta, obtenido limpio
- MISP-0545: esperado alerta, obtenido limpio
- MISP-0546: esperado alerta, obtenido limpio
- MISP-0547: esperado alerta, obtenido limpio
- MISP-0548: esperado alerta, obtenido limpio
- MISP-0549: esperado alerta, obtenido limpio
- MISP-0550: esperado alerta, obtenido limpio
- MISP-0551: esperado alerta, obtenido limpio
- MISP-0552: esperado alerta, obtenido limpio
- MISP-0554: esperado alerta, obtenido limpio
- MISP-0555: esperado alerta, obtenido limpio
- MISP-0556: esperado alerta, obtenido limpio
- MISP-0557: esperado alerta, obtenido limpio
- MISP-0559: esperado alerta, obtenido limpio
- MISP-0561: esperado alerta, obtenido limpio
- MISP-0562: esperado alerta, obtenido limpio
- MISP-0563: esperado alerta, obtenido limpio
- MISP-0564: esperado alerta, obtenido limpio
- MISP-0565: esperado alerta, obtenido limpio
- MISP-0567: esperado alerta, obtenido limpio
- MISP-0569: esperado alerta, obtenido limpio
- MISP-0570: esperado alerta, obtenido limpio
- MISP-0575: esperado alerta, obtenido limpio
- MISP-0576: esperado alerta, obtenido limpio
- MISP-0577: esperado alerta, obtenido limpio
- MISP-0578: esperado alerta, obtenido limpio
- MISP-0579: esperado alerta, obtenido limpio
- MISP-0580: esperado alerta, obtenido limpio
- MISP-0581: esperado alerta, obtenido limpio
- MISP-0583: esperado alerta, obtenido limpio
- MISP-0584: esperado alerta, obtenido limpio
- MISP-0585: esperado alerta, obtenido limpio
- MISP-0586: esperado alerta, obtenido limpio
- MISP-0587: esperado alerta, obtenido limpio
- MISP-0588: esperado alerta, obtenido limpio
- MISP-0590: esperado alerta, obtenido limpio
- MISP-0591: esperado alerta, obtenido limpio
- MISP-0592: esperado alerta, obtenido limpio
- MISP-0594: esperado alerta, obtenido limpio
- MISP-0595: esperado alerta, obtenido limpio
- MISP-0597: esperado alerta, obtenido limpio
- MISP-0598: esperado alerta, obtenido limpio
- MISP-0599: esperado alerta, obtenido limpio
- MISP-0600: esperado alerta, obtenido limpio
- MISP-0601: esperado alerta, obtenido limpio
- MISP-0602: esperado alerta, obtenido limpio
- MISP-0603: esperado alerta, obtenido limpio
- MISP-0605: esperado alerta, obtenido limpio
- MISP-0607: esperado alerta, obtenido limpio
- MISP-0609: esperado alerta, obtenido limpio
- MISP-0611: esperado alerta, obtenido limpio
- MISP-0612: esperado alerta, obtenido limpio
- MISP-0614: esperado alerta, obtenido limpio
- MISP-0615: esperado alerta, obtenido limpio
- MISP-0616: esperado alerta, obtenido limpio
- MISP-0617: esperado alerta, obtenido limpio
- MISP-0618: esperado alerta, obtenido limpio
- MISP-0620: esperado alerta, obtenido limpio
- MISP-0621: esperado alerta, obtenido limpio
- MISP-0624: esperado alerta, obtenido limpio
- MISP-0625: esperado alerta, obtenido limpio
- MISP-0627: esperado alerta, obtenido limpio
- MISP-0628: esperado alerta, obtenido limpio
- MISP-0629: esperado alerta, obtenido limpio
- MISP-0630: esperado alerta, obtenido limpio
- MISP-0631: esperado alerta, obtenido limpio
- MISP-0632: esperado alerta, obtenido limpio
- MISP-0633: esperado alerta, obtenido limpio
- MISP-0634: esperado alerta, obtenido limpio
- MISP-0635: esperado alerta, obtenido limpio
- MISP-0636: esperado alerta, obtenido limpio
- MISP-0639: esperado alerta, obtenido limpio
- MISP-0640: esperado alerta, obtenido limpio
- MISP-0641: esperado alerta, obtenido limpio
- MISP-0643: esperado alerta, obtenido limpio
- MISP-0644: esperado alerta, obtenido limpio
- MISP-0645: esperado alerta, obtenido limpio
- MISP-0646: esperado alerta, obtenido limpio
- MISP-0648: esperado alerta, obtenido limpio
- MISP-0650: esperado alerta, obtenido limpio
- MISP-0652: esperado alerta, obtenido limpio
- MISP-0656: esperado alerta, obtenido limpio
- MISP-0658: esperado alerta, obtenido limpio
- MISP-0660: esperado alerta, obtenido limpio
- MISP-0662: esperado alerta, obtenido limpio
- MISP-0663: esperado alerta, obtenido limpio
- MISP-0664: esperado alerta, obtenido limpio
- MISP-0667: esperado alerta, obtenido limpio
- MISP-0668: esperado alerta, obtenido limpio
- MISP-0669: esperado alerta, obtenido limpio
- MISP-0670: esperado alerta, obtenido limpio
- MISP-0672: esperado alerta, obtenido limpio
- MISP-0673: esperado alerta, obtenido limpio
- MISP-0674: esperado alerta, obtenido limpio
- MISP-0676: esperado alerta, obtenido limpio
- MISP-0677: esperado alerta, obtenido limpio
- MISP-0678: esperado alerta, obtenido limpio
- MISP-0679: esperado alerta, obtenido limpio
- MISP-0680: esperado alerta, obtenido limpio
- MISP-0682: esperado alerta, obtenido limpio
- MISP-0685: esperado alerta, obtenido limpio
- MISP-0686: esperado alerta, obtenido limpio
- MISP-0687: esperado alerta, obtenido limpio
- MISP-0689: esperado alerta, obtenido limpio
- MISP-0691: esperado alerta, obtenido limpio
- MISP-0692: esperado alerta, obtenido limpio
- MISP-0693: esperado alerta, obtenido limpio
- MISP-0694: esperado alerta, obtenido limpio
- MISP-0695: esperado alerta, obtenido limpio
- MISP-0696: esperado alerta, obtenido limpio
- MISP-0701: esperado alerta, obtenido limpio
- MISP-0702: esperado alerta, obtenido limpio
- MISP-0705: esperado alerta, obtenido limpio
- MISP-0706: esperado alerta, obtenido limpio
- MISP-0707: esperado alerta, obtenido limpio
- MISP-0709: esperado alerta, obtenido limpio
- MISP-0710: esperado alerta, obtenido limpio
- MISP-0712: esperado alerta, obtenido limpio
- MISP-0713: esperado alerta, obtenido limpio
- MISP-0714: esperado alerta, obtenido limpio
- MISP-0715: esperado alerta, obtenido limpio
- MISP-0716: esperado alerta, obtenido limpio
- MISP-0717: esperado alerta, obtenido limpio
- MISP-0718: esperado alerta, obtenido limpio
- MISP-0719: esperado alerta, obtenido limpio
- MISP-0720: esperado alerta, obtenido limpio
- MISP-0726: esperado alerta, obtenido limpio
- MISP-0728: esperado alerta, obtenido limpio
- MISP-0729: esperado alerta, obtenido limpio
- MISP-0731: esperado alerta, obtenido limpio
- MISP-0732: esperado alerta, obtenido limpio
- MISP-0734: esperado alerta, obtenido limpio
- MISP-0735: esperado alerta, obtenido limpio
- MISP-0737: esperado alerta, obtenido limpio
- MISP-0738: esperado alerta, obtenido limpio
- MISP-0739: esperado alerta, obtenido limpio
- MISP-0740: esperado alerta, obtenido limpio
- MISP-0741: esperado alerta, obtenido limpio
- MISP-0742: esperado alerta, obtenido limpio
- MISP-0743: esperado alerta, obtenido limpio
- MISP-0744: esperado alerta, obtenido limpio
- MISP-0745: esperado alerta, obtenido limpio
- MISP-0746: esperado alerta, obtenido limpio
- MISP-0747: esperado alerta, obtenido limpio
- MISP-0748: esperado alerta, obtenido limpio
- MISP-0749: esperado alerta, obtenido limpio
- MISP-0750: esperado alerta, obtenido limpio
- MISP-0751: esperado alerta, obtenido limpio
- MISP-0753: esperado alerta, obtenido limpio
- MISP-0754: esperado alerta, obtenido limpio
- MISP-0755: esperado alerta, obtenido limpio
- MISP-0757: esperado alerta, obtenido limpio
- MISP-0758: esperado alerta, obtenido limpio
- MISP-0760: esperado alerta, obtenido limpio
- MISP-0761: esperado alerta, obtenido limpio
- MISP-0763: esperado alerta, obtenido limpio
- MISP-0764: esperado alerta, obtenido limpio
- MISP-0766: esperado alerta, obtenido limpio
- MISP-0767: esperado alerta, obtenido limpio
- MISP-0768: esperado alerta, obtenido limpio
- MISP-0769: esperado alerta, obtenido limpio
- MISP-0770: esperado alerta, obtenido limpio
- MISP-0771: esperado alerta, obtenido limpio
- MISP-0772: esperado alerta, obtenido limpio
- MISP-0773: esperado alerta, obtenido limpio
- MISP-0775: esperado alerta, obtenido limpio
- MISP-0776: esperado alerta, obtenido limpio
- MISP-0778: esperado alerta, obtenido limpio
- MISP-0780: esperado alerta, obtenido limpio
- MISP-0782: esperado alerta, obtenido limpio
- MISP-0784: esperado alerta, obtenido limpio
- MISP-0786: esperado alerta, obtenido limpio
- MISP-0787: esperado alerta, obtenido limpio
- MISP-0788: esperado alerta, obtenido limpio
- MISP-0789: esperado alerta, obtenido limpio
- MISP-0790: esperado alerta, obtenido limpio
- MISP-0793: esperado alerta, obtenido limpio
- MISP-0794: esperado alerta, obtenido limpio
- MISP-0795: esperado alerta, obtenido limpio
- MISP-0797: esperado alerta, obtenido limpio
- MISP-0798: esperado alerta, obtenido limpio
- MISP-0799: esperado alerta, obtenido limpio
- MISP-0801: esperado alerta, obtenido limpio
- MISP-0802: esperado alerta, obtenido limpio
- MISP-0803: esperado alerta, obtenido limpio
- MISP-0804: esperado alerta, obtenido limpio
- MISP-0806: esperado alerta, obtenido limpio
- MISP-0810: esperado alerta, obtenido limpio
- MISP-0811: esperado alerta, obtenido limpio
- MISP-0812: esperado alerta, obtenido limpio
- MISP-0815: esperado alerta, obtenido limpio
- MISP-0817: esperado alerta, obtenido limpio
- MISP-0820: esperado alerta, obtenido limpio
- MISP-0821: esperado alerta, obtenido limpio
- MISP-0823: esperado alerta, obtenido limpio
- MISP-0824: esperado alerta, obtenido limpio
- MISP-0825: esperado alerta, obtenido limpio
- MISP-0827: esperado alerta, obtenido limpio
- MISP-0828: esperado alerta, obtenido limpio
- MISP-0829: esperado alerta, obtenido limpio
- MISP-0830: esperado alerta, obtenido limpio
- MISP-0831: esperado alerta, obtenido limpio
- MISP-0836: esperado alerta, obtenido limpio
- MISP-0837: esperado alerta, obtenido limpio
- MISP-0838: esperado alerta, obtenido limpio
- MISP-0839: esperado alerta, obtenido limpio
- MISP-0840: esperado alerta, obtenido limpio
- MISP-0841: esperado alerta, obtenido limpio
- MISP-0842: esperado alerta, obtenido limpio
- MISP-0845: esperado alerta, obtenido limpio
- MISP-0846: esperado alerta, obtenido limpio
- MISP-0847: esperado alerta, obtenido limpio
- MISP-0849: esperado alerta, obtenido limpio
- MISP-0851: esperado alerta, obtenido limpio
- MISP-0852: esperado alerta, obtenido limpio
- MISP-0854: esperado alerta, obtenido limpio
- MISP-0855: esperado alerta, obtenido limpio
- MISP-0862: esperado alerta, obtenido limpio
- MISP-0864: esperado alerta, obtenido limpio
- MISP-0866: esperado alerta, obtenido limpio
- MISP-0867: esperado alerta, obtenido limpio
- MISP-0870: esperado alerta, obtenido limpio
- MISP-0874: esperado alerta, obtenido limpio
- MISP-0881: esperado alerta, obtenido limpio
- MISP-0883: esperado alerta, obtenido limpio
- MISP-0886: esperado alerta, obtenido limpio
- MISP-0888: esperado alerta, obtenido limpio
- MISP-0890: esperado alerta, obtenido limpio
- MISP-0891: esperado alerta, obtenido limpio
- MISP-0892: esperado alerta, obtenido limpio
- MISP-0893: esperado alerta, obtenido limpio
- MISP-0895: esperado alerta, obtenido limpio
- MISP-0897: esperado alerta, obtenido limpio
- MISP-0899: esperado alerta, obtenido limpio
- MISP-0900: esperado alerta, obtenido limpio
- MISP-0901: esperado alerta, obtenido limpio
- MISP-0903: esperado alerta, obtenido limpio
- MISP-0905: esperado alerta, obtenido limpio
- MISP-0906: esperado alerta, obtenido limpio
- MISP-0908: esperado alerta, obtenido limpio
- MISP-0909: esperado alerta, obtenido limpio
- MISP-0910: esperado alerta, obtenido limpio
- MISP-0911: esperado alerta, obtenido limpio
- MISP-0913: esperado alerta, obtenido limpio
- MISP-0914: esperado alerta, obtenido limpio
- MISP-0915: esperado alerta, obtenido limpio
- MISP-0917: esperado alerta, obtenido limpio
- MISP-0918: esperado alerta, obtenido limpio
- MISP-0920: esperado alerta, obtenido limpio
- MISP-0921: esperado alerta, obtenido limpio
- MISP-0922: esperado alerta, obtenido limpio
- MISP-0924: esperado alerta, obtenido limpio
- MISP-0925: esperado alerta, obtenido limpio
- MISP-0926: esperado alerta, obtenido limpio
- MISP-0928: esperado alerta, obtenido limpio
- MISP-0931: esperado alerta, obtenido limpio
- MISP-0933: esperado alerta, obtenido limpio
- MISP-0937: esperado alerta, obtenido limpio
- MISP-0938: esperado alerta, obtenido limpio
- MISP-0941: esperado alerta, obtenido limpio
- MISP-0942: esperado alerta, obtenido limpio
- MISP-0944: esperado alerta, obtenido limpio
- MISP-0946: esperado alerta, obtenido limpio
- MISP-0947: esperado alerta, obtenido limpio
- MISP-0948: esperado alerta, obtenido limpio
- MISP-0949: esperado alerta, obtenido limpio
- MISP-0951: esperado alerta, obtenido limpio
- MISP-0954: esperado alerta, obtenido limpio
- MISP-0956: esperado alerta, obtenido limpio
- MISP-0957: esperado alerta, obtenido limpio
- MISP-0959: esperado alerta, obtenido limpio
- MISP-0960: esperado alerta, obtenido limpio
- MISP-0961: esperado alerta, obtenido limpio
- MISP-0964: esperado alerta, obtenido limpio
- MISP-0966: esperado alerta, obtenido limpio
- MISP-0968: esperado alerta, obtenido limpio
- MISP-0969: esperado alerta, obtenido limpio
- MISP-0970: esperado alerta, obtenido limpio
- MISP-0971: esperado alerta, obtenido limpio
- MISP-0973: esperado alerta, obtenido limpio
- MISP-0974: esperado alerta, obtenido limpio
- MISP-0976: esperado alerta, obtenido limpio
- MISP-0977: esperado alerta, obtenido limpio
- MISP-0978: esperado alerta, obtenido limpio
- MISP-0980: esperado alerta, obtenido limpio
- MISP-0981: esperado alerta, obtenido limpio
- MISP-0982: esperado alerta, obtenido limpio
- MISP-0983: esperado alerta, obtenido limpio
- MISP-0984: esperado alerta, obtenido limpio
- MISP-0987: esperado alerta, obtenido limpio
- MISP-0989: esperado alerta, obtenido limpio
- MISP-0992: esperado alerta, obtenido limpio
- MISP-0993: esperado alerta, obtenido limpio
- MISP-0994: esperado alerta, obtenido limpio
- MISP-0996: esperado alerta, obtenido limpio
- MISP-0998: esperado alerta, obtenido limpio
- MISP-0999: esperado alerta, obtenido limpio
- MISP-1000: esperado alerta, obtenido limpio
- MISPD-0002: esperado alerta, obtenido limpio
- MISPD-0003: esperado alerta, obtenido limpio
- MISPD-0004: esperado alerta, obtenido limpio
- MISPD-0005: esperado alerta, obtenido limpio
- MISPD-0006: esperado alerta, obtenido limpio
- MISPD-0007: esperado alerta, obtenido limpio
- MISPD-0008: esperado alerta, obtenido limpio
- MISPD-0009: esperado alerta, obtenido limpio
- MISPD-0010: esperado alerta, obtenido limpio
- MISPD-0011: esperado alerta, obtenido limpio
- MISPD-0012: esperado alerta, obtenido limpio
- MISPD-0013: esperado alerta, obtenido limpio
- MISPD-0014: esperado alerta, obtenido limpio
- MISPD-0015: esperado alerta, obtenido limpio
- MISPD-0016: esperado alerta, obtenido limpio
- MISPD-0017: esperado alerta, obtenido limpio
- MISPD-0018: esperado alerta, obtenido limpio
- MISPD-0020: esperado alerta, obtenido limpio
- MISPD-0021: esperado alerta, obtenido limpio
- MISPD-0022: esperado alerta, obtenido limpio
- MISPD-0023: esperado alerta, obtenido limpio
- MISPD-0024: esperado alerta, obtenido limpio
- MISPD-0025: esperado alerta, obtenido limpio
- MISPD-0026: esperado alerta, obtenido limpio
- MISPD-0028: esperado alerta, obtenido limpio
- MISPD-0029: esperado alerta, obtenido limpio
- MISPD-0030: esperado alerta, obtenido limpio
- MISPD-0031: esperado alerta, obtenido limpio
- MISPD-0032: esperado alerta, obtenido limpio
- MISPD-0033: esperado alerta, obtenido limpio
- MISPD-0035: esperado alerta, obtenido limpio
- MISPD-0036: esperado alerta, obtenido limpio
- MISPD-0037: esperado alerta, obtenido limpio
- MISPD-0038: esperado alerta, obtenido limpio
- MISPD-0039: esperado alerta, obtenido limpio
- MISPD-0040: esperado alerta, obtenido limpio
- MISPD-0041: esperado alerta, obtenido limpio
- MISPD-0042: esperado alerta, obtenido limpio
- MISPD-0043: esperado alerta, obtenido limpio
- MISPD-0044: esperado alerta, obtenido limpio
- MISPD-0045: esperado alerta, obtenido limpio
- MISPD-0046: esperado alerta, obtenido limpio
- MISPD-0047: esperado alerta, obtenido limpio
- MISPD-0048: esperado alerta, obtenido limpio
- MISPD-0049: esperado alerta, obtenido limpio
- MISPD-0050: esperado alerta, obtenido limpio
- MISPD-0051: esperado alerta, obtenido limpio
- MISPD-0052: esperado alerta, obtenido limpio
- MISPD-0053: esperado alerta, obtenido limpio
- MISPD-0054: esperado alerta, obtenido limpio
- MISPD-0055: esperado alerta, obtenido limpio
- MISPD-0056: esperado alerta, obtenido limpio
- MISPD-0057: esperado alerta, obtenido limpio
- MISPD-0058: esperado alerta, obtenido limpio
- MISPD-0059: esperado alerta, obtenido limpio
- MISPD-0060: esperado alerta, obtenido limpio
- MISPD-0061: esperado alerta, obtenido limpio
- MISPD-0062: esperado alerta, obtenido limpio
- MISPD-0063: esperado alerta, obtenido limpio
- MISPD-0064: esperado alerta, obtenido limpio
- MISPD-0065: esperado alerta, obtenido limpio
- MISPD-0066: esperado alerta, obtenido limpio
- MISPD-0067: esperado alerta, obtenido limpio
- MISPD-0068: esperado alerta, obtenido limpio
- MISPD-0069: esperado alerta, obtenido limpio
- MISPD-0070: esperado alerta, obtenido limpio
- MISPD-0071: esperado alerta, obtenido limpio
- MISPD-0072: esperado alerta, obtenido limpio
- MISPD-0073: esperado alerta, obtenido limpio
- MISPD-0074: esperado alerta, obtenido limpio
- MISPD-0075: esperado alerta, obtenido limpio
- MISPD-0076: esperado alerta, obtenido limpio
- MISPD-0077: esperado alerta, obtenido limpio
- MISPD-0078: esperado alerta, obtenido limpio
- MISPD-0079: esperado alerta, obtenido limpio
- MISPD-0080: esperado alerta, obtenido limpio
- MISPD-0081: esperado alerta, obtenido limpio
- MISPD-0082: esperado alerta, obtenido limpio
- MISPD-0083: esperado alerta, obtenido limpio
- MISPD-0084: esperado alerta, obtenido limpio
- MISPD-0085: esperado alerta, obtenido limpio
- MISPD-0086: esperado alerta, obtenido limpio
- MISPD-0088: esperado alerta, obtenido limpio
- MISPD-0089: esperado alerta, obtenido limpio
- MISPD-0090: esperado alerta, obtenido limpio
- MISPD-0091: esperado alerta, obtenido limpio
- MISPD-0092: esperado alerta, obtenido limpio
- MISPD-0093: esperado alerta, obtenido limpio
- MISPD-0095: esperado alerta, obtenido limpio
- MISPD-0096: esperado alerta, obtenido limpio
- MISPD-0097: esperado alerta, obtenido limpio
- MISPD-0098: esperado alerta, obtenido limpio
- MISPD-0099: esperado alerta, obtenido limpio
- MISPD-0100: esperado alerta, obtenido limpio
- MISPD-0101: esperado alerta, obtenido limpio
- MISPD-0102: esperado alerta, obtenido limpio
- MISPD-0103: esperado alerta, obtenido limpio
- MISPD-0104: esperado alerta, obtenido limpio
- MISPD-0105: esperado alerta, obtenido limpio
- MISPD-0106: esperado alerta, obtenido limpio
- MISPD-0107: esperado alerta, obtenido limpio
- MISPD-0108: esperado alerta, obtenido limpio
- MISPD-0109: esperado alerta, obtenido limpio
- MISPD-0110: esperado alerta, obtenido limpio
- MISPD-0112: esperado alerta, obtenido limpio
- MISPD-0113: esperado alerta, obtenido limpio
- MISPD-0114: esperado alerta, obtenido limpio
- MISPD-0115: esperado alerta, obtenido limpio
- MISPD-0116: esperado alerta, obtenido limpio
- MISPD-0117: esperado alerta, obtenido limpio
- MISPD-0118: esperado alerta, obtenido limpio
- MISPD-0119: esperado alerta, obtenido limpio
- MISPD-0120: esperado alerta, obtenido limpio
- MISPD-0121: esperado alerta, obtenido limpio
- MISPD-0122: esperado alerta, obtenido limpio
- MISPD-0123: esperado alerta, obtenido limpio
- MISPD-0124: esperado alerta, obtenido limpio
- MISPD-0125: esperado alerta, obtenido limpio
- MISPD-0126: esperado alerta, obtenido limpio
- MISPD-0127: esperado alerta, obtenido limpio
- MISPD-0128: esperado alerta, obtenido limpio
- MISPD-0129: esperado alerta, obtenido limpio
- MISPD-0130: esperado alerta, obtenido limpio
- MISPD-0131: esperado alerta, obtenido limpio
- MISPD-0132: esperado alerta, obtenido limpio
- MISPD-0133: esperado alerta, obtenido limpio
- MISPD-0134: esperado alerta, obtenido limpio
- MISPD-0135: esperado alerta, obtenido limpio
- MISPD-0136: esperado alerta, obtenido limpio
- MISPD-0137: esperado alerta, obtenido limpio
- MISPD-0138: esperado alerta, obtenido limpio
- MISPD-0139: esperado alerta, obtenido limpio
- MISPD-0140: esperado alerta, obtenido limpio
- MISPD-0141: esperado alerta, obtenido limpio
- MISPD-0142: esperado alerta, obtenido limpio
- MISPD-0143: esperado alerta, obtenido limpio
- MISPD-0144: esperado alerta, obtenido limpio
- MISPD-0145: esperado alerta, obtenido limpio
- MISPD-0146: esperado alerta, obtenido limpio
- MISPD-0147: esperado alerta, obtenido limpio
- MISPD-0148: esperado alerta, obtenido limpio
- MISPD-0149: esperado alerta, obtenido limpio
- MISPD-0150: esperado alerta, obtenido limpio
- MISPD-0151: esperado alerta, obtenido limpio
- MISPD-0152: esperado alerta, obtenido limpio
- MISPD-0153: esperado alerta, obtenido limpio
- MISPD-0154: esperado alerta, obtenido limpio
- MISPD-0155: esperado alerta, obtenido limpio
- MISPD-0156: esperado alerta, obtenido limpio
- MISPD-0157: esperado alerta, obtenido limpio
- MISPD-0158: esperado alerta, obtenido limpio
- MISPD-0159: esperado alerta, obtenido limpio
- MISPD-0160: esperado alerta, obtenido limpio
- MISPD-0161: esperado alerta, obtenido limpio
- MISPD-0162: esperado alerta, obtenido limpio
- MISPD-0163: esperado alerta, obtenido limpio
- MISPD-0165: esperado alerta, obtenido limpio
- MISPD-0166: esperado alerta, obtenido limpio
- MISPD-0167: esperado alerta, obtenido limpio
- MISPD-0169: esperado alerta, obtenido limpio
- MISPD-0170: esperado alerta, obtenido limpio
- MISPD-0171: esperado alerta, obtenido limpio
- MISPD-0172: esperado alerta, obtenido limpio
- MISPD-0173: esperado alerta, obtenido limpio
- MISPD-0174: esperado alerta, obtenido limpio
- MISPD-0175: esperado alerta, obtenido limpio
- MISPD-0176: esperado alerta, obtenido limpio
- MISPD-0177: esperado alerta, obtenido limpio
- MISPD-0178: esperado alerta, obtenido limpio
- MISPD-0179: esperado alerta, obtenido limpio
- MISPD-0180: esperado alerta, obtenido limpio
- MISPD-0181: esperado alerta, obtenido limpio
- MISPD-0182: esperado alerta, obtenido limpio
- MISPD-0183: esperado alerta, obtenido limpio
- MISPD-0184: esperado alerta, obtenido limpio
- MISPD-0185: esperado alerta, obtenido limpio
- MISPD-0186: esperado alerta, obtenido limpio
- MISPD-0188: esperado alerta, obtenido limpio
- MISPD-0189: esperado alerta, obtenido limpio
- MISPD-0190: esperado alerta, obtenido limpio
- MISPD-0191: esperado alerta, obtenido limpio
- MISPD-0193: esperado alerta, obtenido limpio
- MISPD-0194: esperado alerta, obtenido limpio
- MISPD-0195: esperado alerta, obtenido limpio
- MISPD-0196: esperado alerta, obtenido limpio
- MISPD-0197: esperado alerta, obtenido limpio
- MISPD-0198: esperado alerta, obtenido limpio
- MISPD-0199: esperado alerta, obtenido limpio
- MISPD-0200: esperado alerta, obtenido limpio
- MISPD-0201: esperado alerta, obtenido limpio
- MISPD-0202: esperado alerta, obtenido limpio
- MISPD-0203: esperado alerta, obtenido limpio
- MISPD-0204: esperado alerta, obtenido limpio
- MISPD-0205: esperado alerta, obtenido limpio
- MISPD-0206: esperado alerta, obtenido limpio
- MISPD-0207: esperado alerta, obtenido limpio
- MISPD-0208: esperado alerta, obtenido limpio
- MISPD-0209: esperado alerta, obtenido limpio
- MISPD-0210: esperado alerta, obtenido limpio
- MISPD-0211: esperado alerta, obtenido limpio
- MISPD-0212: esperado alerta, obtenido limpio
- MISPD-0213: esperado alerta, obtenido limpio
- MISPD-0214: esperado alerta, obtenido limpio
- MISPD-0215: esperado alerta, obtenido limpio
- MISPD-0217: esperado alerta, obtenido limpio
- MISPD-0218: esperado alerta, obtenido limpio
- MISPD-0219: esperado alerta, obtenido limpio
- MISPD-0220: esperado alerta, obtenido limpio
- MISPD-0221: esperado alerta, obtenido limpio
- MISPD-0222: esperado alerta, obtenido limpio
- MISPD-0223: esperado alerta, obtenido limpio
- MISPD-0224: esperado alerta, obtenido limpio
- MISPD-0225: esperado alerta, obtenido limpio
- MISPD-0226: esperado alerta, obtenido limpio
- MISPD-0227: esperado alerta, obtenido limpio
- MISPD-0228: esperado alerta, obtenido limpio
- MISPD-0229: esperado alerta, obtenido limpio
- MISPD-0230: esperado alerta, obtenido limpio
- MISPD-0231: esperado alerta, obtenido limpio
- MISPD-0232: esperado alerta, obtenido limpio
- MISPD-0233: esperado alerta, obtenido limpio
- MISPD-0234: esperado alerta, obtenido limpio
- MISPD-0236: esperado alerta, obtenido limpio
- MISPD-0237: esperado alerta, obtenido limpio
- MISPD-0238: esperado alerta, obtenido limpio
- MISPD-0239: esperado alerta, obtenido limpio
- MISPD-0240: esperado alerta, obtenido limpio
- MISPD-0241: esperado alerta, obtenido limpio
- MISPD-0242: esperado alerta, obtenido limpio
- MISPD-0243: esperado alerta, obtenido limpio
- MISPD-0244: esperado alerta, obtenido limpio
- MISPD-0245: esperado alerta, obtenido limpio
- MISPD-0246: esperado alerta, obtenido limpio
- MISPD-0247: esperado alerta, obtenido limpio
- MISPD-0248: esperado alerta, obtenido limpio
- MISPD-0249: esperado alerta, obtenido limpio
- MISPD-0250: esperado alerta, obtenido limpio
- MISPD-0251: esperado alerta, obtenido limpio
- MISPD-0252: esperado alerta, obtenido limpio
- MISPD-0253: esperado alerta, obtenido limpio
- MISPD-0254: esperado alerta, obtenido limpio
- MISPD-0255: esperado alerta, obtenido limpio
- MISPD-0256: esperado alerta, obtenido limpio
- MISPD-0257: esperado alerta, obtenido limpio
- MISPD-0258: esperado alerta, obtenido limpio
- MISPD-0259: esperado alerta, obtenido limpio
- MISPD-0260: esperado alerta, obtenido limpio
- MISPD-0261: esperado alerta, obtenido limpio
- MISPD-0262: esperado alerta, obtenido limpio
- MISPD-0263: esperado alerta, obtenido limpio
- MISPD-0264: esperado alerta, obtenido limpio
- MISPD-0266: esperado alerta, obtenido limpio
- MISPD-0267: esperado alerta, obtenido limpio
- MISPD-0268: esperado alerta, obtenido limpio
- MISPD-0269: esperado alerta, obtenido limpio
- MISPD-0270: esperado alerta, obtenido limpio
- MISPD-0271: esperado alerta, obtenido limpio
- MISPD-0272: esperado alerta, obtenido limpio
- MISPD-0273: esperado alerta, obtenido limpio
- MISPD-0274: esperado alerta, obtenido limpio
- MISPD-0275: esperado alerta, obtenido limpio
- MISPD-0276: esperado alerta, obtenido limpio
- MISPD-0277: esperado alerta, obtenido limpio
- MISPD-0278: esperado alerta, obtenido limpio
- MISPD-0279: esperado alerta, obtenido limpio
- MISPD-0280: esperado alerta, obtenido limpio
- MISPD-0281: esperado alerta, obtenido limpio
- MISPD-0282: esperado alerta, obtenido limpio
- MISPD-0283: esperado alerta, obtenido limpio
- MISPD-0284: esperado alerta, obtenido limpio
- MISPD-0285: esperado alerta, obtenido limpio
- MISPD-0286: esperado alerta, obtenido limpio
- MISPD-0287: esperado alerta, obtenido limpio
- MISPD-0288: esperado alerta, obtenido limpio
- MISPD-0289: esperado alerta, obtenido limpio
- MISPD-0290: esperado alerta, obtenido limpio
- MISPD-0291: esperado alerta, obtenido limpio
- MISPD-0292: esperado alerta, obtenido limpio
- MISPD-0294: esperado alerta, obtenido limpio
- MISPD-0295: esperado alerta, obtenido limpio
- MISPD-0296: esperado alerta, obtenido limpio
- MISPD-0297: esperado alerta, obtenido limpio
- MISPD-0298: esperado alerta, obtenido limpio
- MISPD-0299: esperado alerta, obtenido limpio
- MISPD-0300: esperado alerta, obtenido limpio
- MISPD-0301: esperado alerta, obtenido limpio
- MISPD-0302: esperado alerta, obtenido limpio
- MISPD-0303: esperado alerta, obtenido limpio
- MISPD-0304: esperado alerta, obtenido limpio
- MISPD-0306: esperado alerta, obtenido limpio
- MISPD-0307: esperado alerta, obtenido limpio
- MISPD-0309: esperado alerta, obtenido limpio
- MISPD-0311: esperado alerta, obtenido limpio
- MISPD-0312: esperado alerta, obtenido limpio
- MISPD-0313: esperado alerta, obtenido limpio
- MISPD-0314: esperado alerta, obtenido limpio
- MISPD-0315: esperado alerta, obtenido limpio
- MISPD-0316: esperado alerta, obtenido limpio
- MISPD-0317: esperado alerta, obtenido limpio
- MISPD-0318: esperado alerta, obtenido limpio
- MISPD-0319: esperado alerta, obtenido limpio
- MISPD-0320: esperado alerta, obtenido limpio
- MISPD-0321: esperado alerta, obtenido limpio
- MISPD-0322: esperado alerta, obtenido limpio
- MISPD-0323: esperado alerta, obtenido limpio
- MISPD-0324: esperado alerta, obtenido limpio
- MISPD-0325: esperado alerta, obtenido limpio
- MISPD-0326: esperado alerta, obtenido limpio
- MISPD-0327: esperado alerta, obtenido limpio
- MISPD-0328: esperado alerta, obtenido limpio
- MISPD-0329: esperado alerta, obtenido limpio
- MISPD-0330: esperado alerta, obtenido limpio
- MISPD-0331: esperado alerta, obtenido limpio
- MISPD-0332: esperado alerta, obtenido limpio
- MISPD-0333: esperado alerta, obtenido limpio
- MISPD-0334: esperado alerta, obtenido limpio
- MISPD-0335: esperado alerta, obtenido limpio
- MISPD-0336: esperado alerta, obtenido limpio
- MISPD-0337: esperado alerta, obtenido limpio
- MISPD-0338: esperado alerta, obtenido limpio
- MISPD-0339: esperado alerta, obtenido limpio
- MISPD-0340: esperado alerta, obtenido limpio
- MISPD-0341: esperado alerta, obtenido limpio
- MISPD-0342: esperado alerta, obtenido limpio
- MISPD-0343: esperado alerta, obtenido limpio
- MISPD-0345: esperado alerta, obtenido limpio
- MISPD-0346: esperado alerta, obtenido limpio
- MISPD-0347: esperado alerta, obtenido limpio
- MISPD-0348: esperado alerta, obtenido limpio
- MISPD-0349: esperado alerta, obtenido limpio
- MISPD-0350: esperado alerta, obtenido limpio
- MISPD-0351: esperado alerta, obtenido limpio
- MISPD-0352: esperado alerta, obtenido limpio
- MISPD-0353: esperado alerta, obtenido limpio
- MISPD-0354: esperado alerta, obtenido limpio
- MISPD-0355: esperado alerta, obtenido limpio
- MISPD-0356: esperado alerta, obtenido limpio
- MISPD-0357: esperado alerta, obtenido limpio
- MISPD-0358: esperado alerta, obtenido limpio
- MISPD-0359: esperado alerta, obtenido limpio
- MISPD-0361: esperado alerta, obtenido limpio
- MISPD-0362: esperado alerta, obtenido limpio
- MISPD-0363: esperado alerta, obtenido limpio
- MISPD-0365: esperado alerta, obtenido limpio
- MISPD-0366: esperado alerta, obtenido limpio
- MISPD-0367: esperado alerta, obtenido limpio
- MISPD-0369: esperado alerta, obtenido limpio
- MISPD-0370: esperado alerta, obtenido limpio
- MISPD-0371: esperado alerta, obtenido limpio
- MISPD-0372: esperado alerta, obtenido limpio
- MISPD-0374: esperado alerta, obtenido limpio
- MISPD-0375: esperado alerta, obtenido limpio
- MISPD-0376: esperado alerta, obtenido limpio
- MISPD-0377: esperado alerta, obtenido limpio
- MISPD-0378: esperado alerta, obtenido limpio
- MISPD-0379: esperado alerta, obtenido limpio
- MISPD-0380: esperado alerta, obtenido limpio
- MISPD-0381: esperado alerta, obtenido limpio
- MISPD-0382: esperado alerta, obtenido limpio
- MISPD-0383: esperado alerta, obtenido limpio
- MISPD-0384: esperado alerta, obtenido limpio
- MISPD-0385: esperado alerta, obtenido limpio
- MISPD-0387: esperado alerta, obtenido limpio
- MISPD-0388: esperado alerta, obtenido limpio
- MISPD-0389: esperado alerta, obtenido limpio
- MISPD-0390: esperado alerta, obtenido limpio
- MISPD-0391: esperado alerta, obtenido limpio
- MISPD-0392: esperado alerta, obtenido limpio
- MISPD-0393: esperado alerta, obtenido limpio
- MISPD-0394: esperado alerta, obtenido limpio
- MISPD-0395: esperado alerta, obtenido limpio
- MISPD-0396: esperado alerta, obtenido limpio
- MISPD-0397: esperado alerta, obtenido limpio
- MISPD-0398: esperado alerta, obtenido limpio
- MISPD-0399: esperado alerta, obtenido limpio
- MISPD-0400: esperado alerta, obtenido limpio
- MISPD-0401: esperado alerta, obtenido limpio
- MISPD-0402: esperado alerta, obtenido limpio
- MISPD-0403: esperado alerta, obtenido limpio
- MISPD-0404: esperado alerta, obtenido limpio
- MISPD-0405: esperado alerta, obtenido limpio
- MISPD-0406: esperado alerta, obtenido limpio
- MISPD-0407: esperado alerta, obtenido limpio
- MISPD-0408: esperado alerta, obtenido limpio
- MISPD-0409: esperado alerta, obtenido limpio
- MISPD-0410: esperado alerta, obtenido limpio
- MISPD-0411: esperado alerta, obtenido limpio
- MISPD-0412: esperado alerta, obtenido limpio
- MISPD-0413: esperado alerta, obtenido limpio
- MISPD-0415: esperado alerta, obtenido limpio
- MISPD-0416: esperado alerta, obtenido limpio
- MISPD-0417: esperado alerta, obtenido limpio
- MISPD-0418: esperado alerta, obtenido limpio
- MISPD-0419: esperado alerta, obtenido limpio
- MISPD-0420: esperado alerta, obtenido limpio
- MISPD-0421: esperado alerta, obtenido limpio
- MISPD-0422: esperado alerta, obtenido limpio
- MISPD-0423: esperado alerta, obtenido limpio
- MISPD-0424: esperado alerta, obtenido limpio
- MISPD-0425: esperado alerta, obtenido limpio
- MISPD-0426: esperado alerta, obtenido limpio
- MISPD-0427: esperado alerta, obtenido limpio
- MISPD-0428: esperado alerta, obtenido limpio
- MISPD-0429: esperado alerta, obtenido limpio
- MISPD-0430: esperado alerta, obtenido limpio
- MISPD-0431: esperado alerta, obtenido limpio
- MISPD-0432: esperado alerta, obtenido limpio
- MISPD-0433: esperado alerta, obtenido limpio
- MISPD-0434: esperado alerta, obtenido limpio
- MISPD-0435: esperado alerta, obtenido limpio
- MISPD-0436: esperado alerta, obtenido limpio
- MISPD-0437: esperado alerta, obtenido limpio
- MISPD-0438: esperado alerta, obtenido limpio
- MISPD-0439: esperado alerta, obtenido limpio
- MISPD-0440: esperado alerta, obtenido limpio
- MISPD-0441: esperado alerta, obtenido limpio
- MISPD-0442: esperado alerta, obtenido limpio
- MISPD-0443: esperado alerta, obtenido limpio
- MISPD-0444: esperado alerta, obtenido limpio
- MISPD-0445: esperado alerta, obtenido limpio
- MISPD-0447: esperado alerta, obtenido limpio
- MISPD-0448: esperado alerta, obtenido limpio
- MISPD-0449: esperado alerta, obtenido limpio
- MISPD-0450: esperado alerta, obtenido limpio
- MISPD-0451: esperado alerta, obtenido limpio
- MISPD-0452: esperado alerta, obtenido limpio
- MISPD-0453: esperado alerta, obtenido limpio
- MISPD-0454: esperado alerta, obtenido limpio
- MISPD-0455: esperado alerta, obtenido limpio
- MISPD-0456: esperado alerta, obtenido limpio
- MISPD-0457: esperado alerta, obtenido limpio
- MISPD-0458: esperado alerta, obtenido limpio
- MISPD-0459: esperado alerta, obtenido limpio
- MISPD-0460: esperado alerta, obtenido limpio
- MISPD-0461: esperado alerta, obtenido limpio
- MISPD-0462: esperado alerta, obtenido limpio
- MISPD-0463: esperado alerta, obtenido limpio
- MISPD-0464: esperado alerta, obtenido limpio
- MISPD-0465: esperado alerta, obtenido limpio
- MISPD-0466: esperado alerta, obtenido limpio
- MISPD-0467: esperado alerta, obtenido limpio
- MISPD-0468: esperado alerta, obtenido limpio
- MISPD-0469: esperado alerta, obtenido limpio
- MISPD-0470: esperado alerta, obtenido limpio
- MISPD-0471: esperado alerta, obtenido limpio
- MISPD-0472: esperado alerta, obtenido limpio
- MISPD-0473: esperado alerta, obtenido limpio
- MISPD-0474: esperado alerta, obtenido limpio
- MISPD-0475: esperado alerta, obtenido limpio
- MISPD-0476: esperado alerta, obtenido limpio
- MISPD-0477: esperado alerta, obtenido limpio
- MISPD-0478: esperado alerta, obtenido limpio
- MISPD-0479: esperado alerta, obtenido limpio
- MISPD-0480: esperado alerta, obtenido limpio
- MISPD-0481: esperado alerta, obtenido limpio
- MISPD-0482: esperado alerta, obtenido limpio
- MISPD-0484: esperado alerta, obtenido limpio
- MISPD-0485: esperado alerta, obtenido limpio
- MISPD-0486: esperado alerta, obtenido limpio
- MISPD-0487: esperado alerta, obtenido limpio
- MISPD-0488: esperado alerta, obtenido limpio
- MISPD-0489: esperado alerta, obtenido limpio
- MISPD-0490: esperado alerta, obtenido limpio
- MISPD-0491: esperado alerta, obtenido limpio
- MISPD-0492: esperado alerta, obtenido limpio
- MISPD-0493: esperado alerta, obtenido limpio
- MISPD-0494: esperado alerta, obtenido limpio
- MISPD-0495: esperado alerta, obtenido limpio
- MISPD-0496: esperado alerta, obtenido limpio
- MISPD-0497: esperado alerta, obtenido limpio
- MISPD-0498: esperado alerta, obtenido limpio
- MISPD-0499: esperado alerta, obtenido limpio
- MISPD-0500: esperado alerta, obtenido limpio
- MISPD-0501: esperado alerta, obtenido limpio
- MISPD-0502: esperado alerta, obtenido limpio
- MISPD-0504: esperado alerta, obtenido limpio
- MISPD-0505: esperado alerta, obtenido limpio
- MISPD-0506: esperado alerta, obtenido limpio
- MISPD-0507: esperado alerta, obtenido limpio
- MISPD-0508: esperado alerta, obtenido limpio
- MISPD-0509: esperado alerta, obtenido limpio
- MISPD-0510: esperado alerta, obtenido limpio
- MISPD-0511: esperado alerta, obtenido limpio
- MISPD-0512: esperado alerta, obtenido limpio
- MISPD-0513: esperado alerta, obtenido limpio
- MISPD-0514: esperado alerta, obtenido limpio
- MISPD-0515: esperado alerta, obtenido limpio
- MISPD-0517: esperado alerta, obtenido limpio
- MISPD-0518: esperado alerta, obtenido limpio
- MISPD-0519: esperado alerta, obtenido limpio
- MISPD-0520: esperado alerta, obtenido limpio
- MISPD-0521: esperado alerta, obtenido limpio
- MISPD-0522: esperado alerta, obtenido limpio
- MISPD-0523: esperado alerta, obtenido limpio
- MISPD-0524: esperado alerta, obtenido limpio
- MISPD-0525: esperado alerta, obtenido limpio
- MISPD-0526: esperado alerta, obtenido limpio
- MISPD-0527: esperado alerta, obtenido limpio
- MISPD-0528: esperado alerta, obtenido limpio
- MISPD-0529: esperado alerta, obtenido limpio
- MISPD-0530: esperado alerta, obtenido limpio
- MISPD-0531: esperado alerta, obtenido limpio
- MISPD-0532: esperado alerta, obtenido limpio
- MISPD-0533: esperado alerta, obtenido limpio
- MISPD-0534: esperado alerta, obtenido limpio
- MISPD-0535: esperado alerta, obtenido limpio
- MISPD-0536: esperado alerta, obtenido limpio
- MISPD-0537: esperado alerta, obtenido limpio
- MISPD-0538: esperado alerta, obtenido limpio
- MISPD-0539: esperado alerta, obtenido limpio
- MISPD-0540: esperado alerta, obtenido limpio
- MISPD-0541: esperado alerta, obtenido limpio
- MISPD-0542: esperado alerta, obtenido limpio
- MISPD-0543: esperado alerta, obtenido limpio
- MISPD-0544: esperado alerta, obtenido limpio
- MISPD-0545: esperado alerta, obtenido limpio
- MISPD-0546: esperado alerta, obtenido limpio
- MISPD-0547: esperado alerta, obtenido limpio
- MISPD-0548: esperado alerta, obtenido limpio
- MISPD-0549: esperado alerta, obtenido limpio
- MISPD-0550: esperado alerta, obtenido limpio
- MISPD-0551: esperado alerta, obtenido limpio
- MISPD-0552: esperado alerta, obtenido limpio
- MISPD-0553: esperado alerta, obtenido limpio
- MISPD-0554: esperado alerta, obtenido limpio
- MISPD-0555: esperado alerta, obtenido limpio
- MISPD-0556: esperado alerta, obtenido limpio
- MISPD-0557: esperado alerta, obtenido limpio
- MISPD-0558: esperado alerta, obtenido limpio
- MISPD-0559: esperado alerta, obtenido limpio
- MISPD-0560: esperado alerta, obtenido limpio
- MISPD-0561: esperado alerta, obtenido limpio
- MISPD-0562: esperado alerta, obtenido limpio
- MISPD-0563: esperado alerta, obtenido limpio
- MISPD-0564: esperado alerta, obtenido limpio
- MISPD-0565: esperado alerta, obtenido limpio
- MISPD-0566: esperado alerta, obtenido limpio
- MISPD-0567: esperado alerta, obtenido limpio
- MISPD-0568: esperado alerta, obtenido limpio
- MISPD-0569: esperado alerta, obtenido limpio
- MISPD-0570: esperado alerta, obtenido limpio
- MISPD-0571: esperado alerta, obtenido limpio
- MISPD-0572: esperado alerta, obtenido limpio
- MISPD-0573: esperado alerta, obtenido limpio
- MISPD-0574: esperado alerta, obtenido limpio
- MISPD-0575: esperado alerta, obtenido limpio
- MISPD-0576: esperado alerta, obtenido limpio
- MISPD-0577: esperado alerta, obtenido limpio
- MISPD-0578: esperado alerta, obtenido limpio
- MISPD-0579: esperado alerta, obtenido limpio
- MISPD-0580: esperado alerta, obtenido limpio
- MISPD-0581: esperado alerta, obtenido limpio
- MISPD-0583: esperado alerta, obtenido limpio
- MISPD-0584: esperado alerta, obtenido limpio
- MISPD-0585: esperado alerta, obtenido limpio
- MISPD-0586: esperado alerta, obtenido limpio
- MISPD-0587: esperado alerta, obtenido limpio
- MISPD-0588: esperado alerta, obtenido limpio
- MISPD-0589: esperado alerta, obtenido limpio
- MISPD-0590: esperado alerta, obtenido limpio
- MISPD-0591: esperado alerta, obtenido limpio
- MISPD-0592: esperado alerta, obtenido limpio
- MISPD-0593: esperado alerta, obtenido limpio
- MISPD-0594: esperado alerta, obtenido limpio
- MISPD-0595: esperado alerta, obtenido limpio
- MISPD-0596: esperado alerta, obtenido limpio
- MISPD-0597: esperado alerta, obtenido limpio
- MISPD-0598: esperado alerta, obtenido limpio
- MISPD-0599: esperado alerta, obtenido limpio
- MISPD-0600: esperado alerta, obtenido limpio
- MISPD-0601: esperado alerta, obtenido limpio
- MISPD-0602: esperado alerta, obtenido limpio
- MISPD-0603: esperado alerta, obtenido limpio
- MISPD-0604: esperado alerta, obtenido limpio
- MISPD-0605: esperado alerta, obtenido limpio
- MISPD-0607: esperado alerta, obtenido limpio
- MISPD-0608: esperado alerta, obtenido limpio
- MISPD-0609: esperado alerta, obtenido limpio
- MISPD-0610: esperado alerta, obtenido limpio
- MISPD-0611: esperado alerta, obtenido limpio
- MISPD-0612: esperado alerta, obtenido limpio
- MISPD-0614: esperado alerta, obtenido limpio
- MISPD-0615: esperado alerta, obtenido limpio
- MISPD-0616: esperado alerta, obtenido limpio
- MISPD-0617: esperado alerta, obtenido limpio
- MISPD-0618: esperado alerta, obtenido limpio
- MISPD-0619: esperado alerta, obtenido limpio
- MISPD-0620: esperado alerta, obtenido limpio
- MISPD-0621: esperado alerta, obtenido limpio
- MISPD-0622: esperado alerta, obtenido limpio
- MISPD-0623: esperado alerta, obtenido limpio
- MISPD-0624: esperado alerta, obtenido limpio
- MISPD-0625: esperado alerta, obtenido limpio
- MISPD-0626: esperado alerta, obtenido limpio
- MISPD-0627: esperado alerta, obtenido limpio
- MISPD-0628: esperado alerta, obtenido limpio
- MISPD-0629: esperado alerta, obtenido limpio
- MISPD-0630: esperado alerta, obtenido limpio
- MISPD-0631: esperado alerta, obtenido limpio
- MISPD-0632: esperado alerta, obtenido limpio
- MISPD-0633: esperado alerta, obtenido limpio
- MISPD-0634: esperado alerta, obtenido limpio
- MISPD-0635: esperado alerta, obtenido limpio
- MISPD-0636: esperado alerta, obtenido limpio
- MISPD-0637: esperado alerta, obtenido limpio
- MISPD-0638: esperado alerta, obtenido limpio
- MISPD-0639: esperado alerta, obtenido limpio
- MISPD-0640: esperado alerta, obtenido limpio
- MISPD-0641: esperado alerta, obtenido limpio
- MISPD-0642: esperado alerta, obtenido limpio
- MISPD-0643: esperado alerta, obtenido limpio
- MISPD-0644: esperado alerta, obtenido limpio
- MISPD-0645: esperado alerta, obtenido limpio
- MISPD-0646: esperado alerta, obtenido limpio
- MISPD-0647: esperado alerta, obtenido limpio
- MISPD-0648: esperado alerta, obtenido limpio
- MISPD-0649: esperado alerta, obtenido limpio
- MISPD-0650: esperado alerta, obtenido limpio
- MISPD-0651: esperado alerta, obtenido limpio
- MISPD-0652: esperado alerta, obtenido limpio
- MISPD-0653: esperado alerta, obtenido limpio
- MISPD-0654: esperado alerta, obtenido limpio
- MISPD-0655: esperado alerta, obtenido limpio
- MISPD-0656: esperado alerta, obtenido limpio
- MISPD-0657: esperado alerta, obtenido limpio
- MISPD-0658: esperado alerta, obtenido limpio
- MISPD-0659: esperado alerta, obtenido limpio
- MISPD-0660: esperado alerta, obtenido limpio
- MISPD-0661: esperado alerta, obtenido limpio
- MISPD-0662: esperado alerta, obtenido limpio
- MISPD-0663: esperado alerta, obtenido limpio
- MISPD-0664: esperado alerta, obtenido limpio
- MISPD-0665: esperado alerta, obtenido limpio
- MISPD-0666: esperado alerta, obtenido limpio
- MISPD-0667: esperado alerta, obtenido limpio
- MISPD-0668: esperado alerta, obtenido limpio
- MISPD-0669: esperado alerta, obtenido limpio
- MISPD-0670: esperado alerta, obtenido limpio
- MISPD-0671: esperado alerta, obtenido limpio
- MISPD-0672: esperado alerta, obtenido limpio
- MISPD-0673: esperado alerta, obtenido limpio
- MISPD-0674: esperado alerta, obtenido limpio
- MISPD-0675: esperado alerta, obtenido limpio
- MISPD-0676: esperado alerta, obtenido limpio
- MISPD-0677: esperado alerta, obtenido limpio
- MISPD-0678: esperado alerta, obtenido limpio
- MISPD-0679: esperado alerta, obtenido limpio
- MISPD-0680: esperado alerta, obtenido limpio
- MISPD-0681: esperado alerta, obtenido limpio
- MISPD-0682: esperado alerta, obtenido limpio
- MISPD-0683: esperado alerta, obtenido limpio
- MISPD-0684: esperado alerta, obtenido limpio
- MISPD-0685: esperado alerta, obtenido limpio
- MISPD-0686: esperado alerta, obtenido limpio
- MISPD-0687: esperado alerta, obtenido limpio
- MISPD-0688: esperado alerta, obtenido limpio
- MISPD-0690: esperado alerta, obtenido limpio
- MISPD-0691: esperado alerta, obtenido limpio
- MISPD-0692: esperado alerta, obtenido limpio
- MISPD-0693: esperado alerta, obtenido limpio
- MISPD-0694: esperado alerta, obtenido limpio
- MISPD-0695: esperado alerta, obtenido limpio
- MISPD-0696: esperado alerta, obtenido limpio
- MISPD-0697: esperado alerta, obtenido limpio
- MISPD-0698: esperado alerta, obtenido limpio
- MISPD-0699: esperado alerta, obtenido limpio
- MISPD-0700: esperado alerta, obtenido limpio
- MISPD-0701: esperado alerta, obtenido limpio
- MISPD-0702: esperado alerta, obtenido limpio
- MISPD-0703: esperado alerta, obtenido limpio
- MISPD-0704: esperado alerta, obtenido limpio
- MISPD-0705: esperado alerta, obtenido limpio
- MISPD-0706: esperado alerta, obtenido limpio
- MISPD-0707: esperado alerta, obtenido limpio
- MISPD-0708: esperado alerta, obtenido limpio
- MISPD-0709: esperado alerta, obtenido limpio
- MISPD-0710: esperado alerta, obtenido limpio
- MISPD-0711: esperado alerta, obtenido limpio
- MISPD-0712: esperado alerta, obtenido limpio
- MISPD-0713: esperado alerta, obtenido limpio
- MISPD-0714: esperado alerta, obtenido limpio
- MISPD-0715: esperado alerta, obtenido limpio
- MISPD-0716: esperado alerta, obtenido limpio
- MISPD-0717: esperado alerta, obtenido limpio
- MISPD-0718: esperado alerta, obtenido limpio
- MISPD-0719: esperado alerta, obtenido limpio
- MISPD-0720: esperado alerta, obtenido limpio
- MISPD-0721: esperado alerta, obtenido limpio
- MISPD-0722: esperado alerta, obtenido limpio
- MISPD-0723: esperado alerta, obtenido limpio
- MISPD-0724: esperado alerta, obtenido limpio
- MISPD-0725: esperado alerta, obtenido limpio
- MISPD-0726: esperado alerta, obtenido limpio
- MISPD-0727: esperado alerta, obtenido limpio
- MISPD-0728: esperado alerta, obtenido limpio
- MISPD-0729: esperado alerta, obtenido limpio
- MISPD-0730: esperado alerta, obtenido limpio
- MISPD-0731: esperado alerta, obtenido limpio
- MISPD-0732: esperado alerta, obtenido limpio
- MISPD-0733: esperado alerta, obtenido limpio
- MISPD-0734: esperado alerta, obtenido limpio
- MISPD-0735: esperado alerta, obtenido limpio
- MISPD-0736: esperado alerta, obtenido limpio
- MISPD-0737: esperado alerta, obtenido limpio
- MISPD-0738: esperado alerta, obtenido limpio
- MISPD-0739: esperado alerta, obtenido limpio
- MISPD-0740: esperado alerta, obtenido limpio
- MISPD-0741: esperado alerta, obtenido limpio
- MISPD-0742: esperado alerta, obtenido limpio
- MISPD-0743: esperado alerta, obtenido limpio
- MISPD-0744: esperado alerta, obtenido limpio
- MISPD-0745: esperado alerta, obtenido limpio
- MISPD-0746: esperado alerta, obtenido limpio
- MISPD-0747: esperado alerta, obtenido limpio
- MISPD-0748: esperado alerta, obtenido limpio
- MISPD-0749: esperado alerta, obtenido limpio
- MISPD-0750: esperado alerta, obtenido limpio
- MISPD-0751: esperado alerta, obtenido limpio
- MISPD-0752: esperado alerta, obtenido limpio
- MISPD-0753: esperado alerta, obtenido limpio
- MISPD-0755: esperado alerta, obtenido limpio
- MISPD-0756: esperado alerta, obtenido limpio
- MISPD-0757: esperado alerta, obtenido limpio
- MISPD-0758: esperado alerta, obtenido limpio
- MISPD-0759: esperado alerta, obtenido limpio
- MISPD-0760: esperado alerta, obtenido limpio
- MISPD-0761: esperado alerta, obtenido limpio
- MISPD-0762: esperado alerta, obtenido limpio
- MISPD-0763: esperado alerta, obtenido limpio
- MISPD-0764: esperado alerta, obtenido limpio
- MISPD-0765: esperado alerta, obtenido limpio
- MISPD-0766: esperado alerta, obtenido limpio
- MISPD-0767: esperado alerta, obtenido limpio
- MISPD-0768: esperado alerta, obtenido limpio
- MISPD-0769: esperado alerta, obtenido limpio
- MISPD-0770: esperado alerta, obtenido limpio
- MISPD-0771: esperado alerta, obtenido limpio
- MISPD-0772: esperado alerta, obtenido limpio
- MISPD-0773: esperado alerta, obtenido limpio
- MISPD-0774: esperado alerta, obtenido limpio
- MISPD-0775: esperado alerta, obtenido limpio
- MISPD-0776: esperado alerta, obtenido limpio
- MISPD-0777: esperado alerta, obtenido limpio
- MISPD-0778: esperado alerta, obtenido limpio
- MISPD-0779: esperado alerta, obtenido limpio
- MISPD-0781: esperado alerta, obtenido limpio
- MISPD-0782: esperado alerta, obtenido limpio
- MISPD-0783: esperado alerta, obtenido limpio
- MISPD-0784: esperado alerta, obtenido limpio
- MISPD-0785: esperado alerta, obtenido limpio
- MISPD-0786: esperado alerta, obtenido limpio
- MISPD-0787: esperado alerta, obtenido limpio
- MISPD-0788: esperado alerta, obtenido limpio
- MISPD-0789: esperado alerta, obtenido limpio
- MISPD-0790: esperado alerta, obtenido limpio
- MISPD-0791: esperado alerta, obtenido limpio
- MISPD-0792: esperado alerta, obtenido limpio
- MISPD-0793: esperado alerta, obtenido limpio
- MISPD-0794: esperado alerta, obtenido limpio
- MISPD-0795: esperado alerta, obtenido limpio
- MISPD-0796: esperado alerta, obtenido limpio
- MISPD-0797: esperado alerta, obtenido limpio
- MISPD-0799: esperado alerta, obtenido limpio
- MISPD-0800: esperado alerta, obtenido limpio
- MISPI-0015: esperado alerta, obtenido limpio
