/* Generado por tools/attack/build-coverage.mjs desde data/attack/rules.json. No editar a mano.
 * Cada regla: técnicas ATT&CK, campos canónicos que necesita, títulos en español e inglés, y la lógica (para exportar a Sigma). */
const COBERTURA_REGLAS = [
 {
  "id": "SL-ATT-001",
  "t": [
   "T1110.001"
  ],
  "campos": [
   "eid"
  ],
  "es": "Adivinanza de contraseña: fallos repetidos de una cuenta desde una IP",
  "en": "Password guessing: repeated failures on one account from one IP",
  "tactic": "credential-access",
  "severity": "High",
  "description": "Varios fallos de inicio de sesión de la misma cuenta desde la misma IP en una ventana corta.",
  "fields": [
   "ts",
   "user",
   "ip",
   "eid",
   "status"
  ],
  "logic": {
   "where": [
    {
     "field": "eid",
     "op": "in",
     "value": [
      "4625"
     ]
    }
   ],
   "group_by": [
    "user",
    "ip"
   ],
   "window_min": 10,
   "min_count": 5
  },
  "false_positives": "Usuario que escribe mal la contraseña varias veces; cuentas de servicio con contraseña caducada."
 },
 {
  "id": "SL-ATT-002",
  "t": [
   "T1110.003"
  ],
  "campos": [
   "eid"
  ],
  "es": "Pulverización de contraseñas: un origen falla con muchas cuentas distintas",
  "en": "Password spraying: one source fails against many accounts",
  "tactic": "credential-access",
  "severity": "High",
  "description": "Una misma IP falla al autenticar con muchas cuentas distintas en poco tiempo.",
  "fields": [
   "ts",
   "user",
   "ip",
   "eid",
   "status"
  ],
  "logic": {
   "where": [
    {
     "field": "eid",
     "op": "in",
     "value": [
      "4625"
     ]
    }
   ],
   "group_by": [
    "ip"
   ],
   "window_min": 15,
   "min_count": 10,
   "distinct_field": "user",
   "min_distinct": 10
  },
  "false_positives": "Escaneos autorizados, sincronización de directorios con un origen mal configurado."
 },
 {
  "id": "SL-ATT-003",
  "t": [
   "T1078"
  ],
  "campos": [
   "eid",
   "logon",
   "ip"
  ],
  "es": "Inicio de sesión válido desde una IP externa",
  "en": "Valid sign-in from an external IP",
  "tactic": "initial-access",
  "severity": "Medium",
  "description": "Inicio exitoso de red o remoto de una cuenta desde una IP pública.",
  "fields": [
   "ts",
   "user",
   "ip",
   "eid",
   "status",
   "logon"
  ],
  "logic": {
   "where": [
    {
     "field": "eid",
     "op": "eq",
     "value": "4624"
    },
    {
     "field": "logon",
     "op": "in",
     "value": [
      "3",
      "10"
     ]
    },
    {
     "field": "ip",
     "op": "external_ip"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Teletrabajo con VPN que sale por IP pública; proveedores externos autorizados."
 },
 {
  "id": "SL-ATT-004",
  "t": [
   "T1021.001"
  ],
  "campos": [
   "eid",
   "logon"
  ],
  "es": "Movimiento lateral por RDP: una cuenta entra a varios equipos",
  "en": "RDP lateral movement: one account logs on to several hosts",
  "tactic": "lateral-movement",
  "severity": "High",
  "description": "La misma cuenta inicia sesión por RDP en varios equipos distintos en una hora.",
  "fields": [
   "ts",
   "user",
   "dest",
   "eid",
   "logon",
   "status"
  ],
  "logic": {
   "where": [
    {
     "field": "eid",
     "op": "eq",
     "value": "4624"
    },
    {
     "field": "logon",
     "op": "eq",
     "value": "10"
    }
   ],
   "group_by": [
    "user"
   ],
   "window_min": 60,
   "min_count": 3,
   "distinct_field": "dest",
   "min_distinct": 3
  },
  "false_positives": "Administradores que mantienen varias sesiones de salto autorizadas."
 },
 {
  "id": "SL-ATT-005",
  "t": [
   "T1059.001"
  ],
  "campos": [
   "proc"
  ],
  "es": "PowerShell con comando codificado",
  "en": "PowerShell with an encoded command",
  "tactic": "execution",
  "severity": "High",
  "description": "PowerShell ejecutado con argumentos codificados, usado para ocultar el comando real.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "contains",
     "value": "powershell"
    },
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "-enc",
      "-encodedcommand"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Herramientas de administración y despliegue que codifican scripts."
 },
 {
  "id": "SL-ATT-006",
  "t": [
   "T1105"
  ],
  "campos": [
   "proc"
  ],
  "es": "Descarga de herramienta con certutil",
  "en": "Tool download with certutil",
  "tactic": "command-and-control",
  "severity": "High",
  "description": "certutil usado con la opción de caché de URL para descargar archivos.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "contains",
     "value": "certutil"
    },
    {
     "field": "proc",
     "op": "contains",
     "value": "urlcache"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Instalaciones o scripts administrativos que usan certutil para descargar certificados."
 },
 {
  "id": "SL-ATT-007",
  "t": [
   "T1490"
  ],
  "campos": [
   "proc"
  ],
  "es": "Borrado de copias de sombra del sistema",
  "en": "Deletion of system shadow copies",
  "tactic": "impact",
  "severity": "Critical",
  "description": "vssadmin usado para eliminar las copias de sombra, lo que impide la recuperación.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "contains",
     "value": "vssadmin"
    },
    {
     "field": "proc",
     "op": "contains",
     "value": "delete shadows"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Muy poco frecuente fuera de tareas de mantenimiento planificadas."
 },
 {
  "id": "SL-ATT-008",
  "t": [
   "T1098"
  ],
  "campos": [
   "eid"
  ],
  "es": "Cuenta añadida a un grupo de seguridad",
  "en": "Account added to a security group",
  "tactic": "persistence",
  "severity": "High",
  "description": "Una cuenta se agrega a un grupo de seguridad (global, local o universal).",
  "fields": [
   "ts",
   "user",
   "host",
   "eid",
   "action"
  ],
  "logic": {
   "where": [
    {
     "field": "eid",
     "op": "in",
     "value": [
      "4728",
      "4732",
      "4756"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Altas legítimas de personal y gestión de grupos por parte de TI."
 },
 {
  "id": "SL-ATT-009",
  "t": [
   "T1053.005"
  ],
  "campos": [
   "eid"
  ],
  "es": "Tarea programada creada",
  "en": "Scheduled task created",
  "tactic": "persistence",
  "severity": "Medium",
  "description": "Se crea una tarea programada, un mecanismo común para persistencia.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "eid",
     "op": "eq",
     "value": "4698"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Instaladores de software y herramientas de mantenimiento."
 },
 {
  "id": "SL-ATT-010",
  "t": [
   "T1003.001"
  ],
  "campos": [
   "proc"
  ],
  "es": "Herramienta de volcado de credenciales",
  "en": "Credential dumping tool",
  "tactic": "credential-access",
  "severity": "Critical",
  "description": "Argumentos típicos de herramientas de volcado de credenciales de LSASS.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "mimikatz",
      "sekurlsa"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Pruebas de penetración autorizadas con las mismas herramientas."
 },
 {
  "id": "SL-ATT-011",
  "t": [
   "T1685.005"
  ],
  "campos": [
   "eid"
  ],
  "es": "Registro de eventos de Windows borrado",
  "en": "Windows event log cleared",
  "tactic": "defense-impairment",
  "severity": "High",
  "description": "El registro de seguridad fue borrado (evento 1102).",
  "fields": [
   "ts",
   "host",
   "eid",
   "user"
  ],
  "logic": {
   "where": [
    {
     "field": "eid",
     "op": "eq",
     "value": "1102"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Mantenimiento planificado del registro; muy raro fuera de eso."
 },
 {
  "id": "SL-ATT-012",
  "t": [
   "T1685"
  ],
  "campos": [
   "proc"
  ],
  "es": "Protección en tiempo real de Defender desactivada",
  "en": "Defender real-time protection disabled",
  "tactic": "defense-impairment",
  "severity": "Critical",
  "description": "PowerShell desactiva la monitorización en tiempo real del antivirus.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "contains",
     "value": "Set-MpPreference"
    },
    {
     "field": "proc",
     "op": "contains",
     "value": "DisableRealtimeMonitoring"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Administración de equipos de prueba o de laboratorio."
 },
 {
  "id": "SL-ATT-013",
  "t": [
   "T1136.001"
  ],
  "campos": [
   "proc"
  ],
  "es": "Cuenta local creada desde la línea de comandos",
  "en": "Local account created from the command line",
  "tactic": "persistence",
  "severity": "Medium",
  "description": "net user usado con /add para crear una cuenta local.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "contains",
     "value": "net user"
    },
    {
     "field": "proc",
     "op": "contains",
     "value": "/add"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Scripts de aprovisionamiento de equipos."
 },
 {
  "id": "SL-ATT-014",
  "t": [
   "T1204.002"
  ],
  "campos": [
   "parent",
   "proc"
  ],
  "es": "Proceso de Office que lanza un intérprete de comandos",
  "en": "Office process launches a command interpreter",
  "tactic": "execution",
  "severity": "High",
  "description": "Una aplicación de Office (Word, Excel, PowerPoint, Outlook) inicia cmd, PowerShell, wscript o mshta. Suele indicar un documento malicioso con macro o un enlace.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc",
   "parent"
  ],
  "logic": {
   "where": [
    {
     "field": "parent",
     "op": "any_contains",
     "value": [
      "winword",
      "excel",
      "powerpnt",
      "outlook"
     ]
    },
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "cmd.exe",
      "powershell",
      "wscript",
      "cscript",
      "mshta"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Complementos de Office que ejecutan scripts legítimos; instaladores de plantillas."
 },
 {
  "id": "SL-ATT-015",
  "t": [
   "T1046",
   "T1595"
  ],
  "campos": [
   "action"
  ],
  "es": "Barrido de red: un origen intenta llegar a muchos destinos bloqueados",
  "en": "Network sweep: one source reaches many blocked destinations",
  "tactic": "discovery",
  "severity": "Medium",
  "description": "Una misma IP origen recibe bloqueos de firewall hacia muchos destinos o puertos distintos en pocos minutos. Es el patrón de un escaneo de servicios.",
  "fields": [
   "ts",
   "ip",
   "dest",
   "action"
  ],
  "logic": {
   "where": [
    {
     "field": "action",
     "op": "contains",
     "value": "deny"
    }
   ],
   "group_by": [
    "ip"
   ],
   "window_min": 5,
   "min_count": 5,
   "distinct_field": "dest",
   "min_distinct": 5
  },
  "false_positives": "Escáneres de vulnerabilidades autorizados; monitores de disponibilidad mal configurados."
 },
 {
  "id": "SL-ATT-016",
  "t": [
   "T1053.003"
  ],
  "campos": [
   "proc"
  ],
  "es": "Modificación de cron en Linux",
  "en": "Cron modification on Linux",
  "tactic": "persistence",
  "severity": "Medium",
  "description": "Se edita o borra una tarea cron desde la línea de comandos. Es un mecanismo frecuente de persistencia en Linux.",
  "fields": [
   "ts",
   "host",
   "user",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "crontab -e",
      "crontab -r",
      "/etc/cron.d/",
      "/etc/crontab"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Administración normal de tareas programadas y sistemas de gestión de configuración."
 },
 {
  "id": "SL-ATT-017",
  "t": [
   "T1047"
  ],
  "campos": [
   "proc"
  ],
  "es": "WMI ejecuta un proceso en remoto o local",
  "en": "WMI runs a process locally or remotely",
  "tactic": "execution",
  "severity": "High",
  "description": "wmic usado con process call create para lanzar un proceso.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "contains",
     "value": "wmic"
    },
    {
     "field": "proc",
     "op": "contains",
     "value": "process call create"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Herramientas de administración y de inventario."
 },
 {
  "id": "SL-ATT-018",
  "t": [
   "T1218.010"
  ],
  "campos": [
   "proc"
  ],
  "es": "Regsvr32 carga un script remoto",
  "en": "Regsvr32 loads a remote script",
  "tactic": "stealth",
  "severity": "High",
  "description": "regsvr32 con /i: apuntando a una URL, técnica para ejecutar código remoto con un binario firmado.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "contains",
     "value": "regsvr32"
    },
    {
     "field": "proc",
     "op": "contains",
     "value": "/i:http"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Pocas; algunos instaladores usan regsvr32 con rutas locales."
 },
 {
  "id": "SL-ATT-019",
  "t": [
   "T1218.005"
  ],
  "campos": [
   "proc"
  ],
  "es": "Mshta ejecuta contenido desde una URL",
  "en": "Mshta runs content from a URL",
  "tactic": "stealth",
  "severity": "High",
  "description": "mshta con una URL, un patrón común para ejecutar scripts desde Internet.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "contains",
     "value": "mshta"
    },
    {
     "field": "proc",
     "op": "contains",
     "value": "http"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Pocas en equipos de usuario final."
 },
 {
  "id": "SL-ATT-020",
  "t": [
   "T1197"
  ],
  "campos": [
   "proc"
  ],
  "es": "BITS usado para descargar un archivo",
  "en": "BITS used to download a file",
  "tactic": "stealth",
  "severity": "Medium",
  "description": "bitsadmin con /transfer, usado para descargar archivos sin llamar a un navegador.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "contains",
     "value": "bitsadmin"
    },
    {
     "field": "proc",
     "op": "contains",
     "value": "/transfer"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Actualizadores de software que usan BITS."
 },
 {
  "id": "SL-ATT-021",
  "t": [
   "T1569.002"
  ],
  "campos": [
   "proc"
  ],
  "es": "PsExec crea un servicio remoto",
  "en": "PsExec creates a remote service",
  "tactic": "execution",
  "severity": "High",
  "description": "PsExec o su servicio PSEXESVC, usado para ejecutar comandos en equipos remotos.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "psexesvc",
      "psexec"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Administración remota legítima con PsExec."
 },
 {
  "id": "SL-ATT-022",
  "t": [
   "T1543.003"
  ],
  "campos": [
   "eid"
  ],
  "es": "Servicio nuevo instalado",
  "en": "New service installed",
  "tactic": "persistence",
  "severity": "Medium",
  "description": "Se instala un servicio de Windows (eventos 7045 o 4697).",
  "fields": [
   "ts",
   "host",
   "eid"
  ],
  "logic": {
   "where": [
    {
     "field": "eid",
     "op": "in",
     "value": [
      "7045",
      "4697"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Instalación de software y controladores."
 },
 {
  "id": "SL-ATT-023",
  "t": [
   "T1003.003"
  ],
  "campos": [
   "proc"
  ],
  "es": "Volcado de la base de Active Directory (NTDS.dit)",
  "en": "Active Directory database dump (NTDS.dit)",
  "tactic": "credential-access",
  "severity": "Critical",
  "description": "ntdsutil con la opción IFM (install from media), que copia la base NTDS.dit de un controlador de dominio.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "contains",
     "value": "ntdsutil"
    },
    {
     "field": "proc",
     "op": "contains",
     "value": "ifm"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Mantenimiento de controladores de dominio por parte de administradores."
 },
 {
  "id": "SL-ATT-024",
  "t": [
   "T1003.002"
  ],
  "campos": [
   "proc"
  ],
  "es": "Volcado de la base SAM o del registro de seguridad",
  "en": "SAM or security hive dump",
  "tactic": "credential-access",
  "severity": "High",
  "description": "reg save sobre las colmenas SAM, SECURITY o SYSTEM, usado para extraer hashes locales.",
  "fields": [
   "ts",
   "host",
   "eid",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "contains",
     "value": "reg save"
    },
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "hklm\\sam",
      "hklm\\security",
      "hklm\\system"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Copias de seguridad de registro hechas por herramientas."
 },
 {
  "id": "SL-ATT-025",
  "t": [
   "T1087.002"
  ],
  "campos": [
   "proc"
  ],
  "es": "Consulta de grupos privilegiados del dominio",
  "en": "Query of privileged domain groups",
  "tactic": "discovery",
  "severity": "Low",
  "description": "net group consultando Domain Admins o Enterprise Admins, reconocimiento común tras una intrusión.",
  "fields": [
   "ts",
   "user",
   "host",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "contains",
     "value": "net group"
    },
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "domain admins",
      "enterprise admins"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Auditorías y herramientas de inventario de TI."
 },
 {
  "id": "SL-ATT-026",
  "t": [
   "T1136.002"
  ],
  "campos": [
   "eid"
  ],
  "es": "Cuenta de dominio creada",
  "en": "Domain account created",
  "tactic": "persistence",
  "severity": "High",
  "description": "Se crea una cuenta en Active Directory (evento 4720).",
  "fields": [
   "ts",
   "user",
   "host",
   "eid",
   "action"
  ],
  "logic": {
   "where": [
    {
     "field": "eid",
     "op": "eq",
     "value": "4720"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Altas legítimas de personal."
 },
 {
  "id": "SL-ATT-027",
  "t": [
   "T1558.003"
  ],
  "campos": [
   "eid",
   "enc"
  ],
  "es": "Kerberoasting: ticket de servicio con cifrado RC4",
  "en": "Kerberoasting: service ticket with RC4 encryption",
  "tactic": "credential-access",
  "severity": "High",
  "description": "Se solicita un ticket de servicio (evento 4769) cifrado con RC4 (0x17). Es lo que hace una herramienta de Kerberoasting para luego descifrar la contraseña de la cuenta de servicio offline.",
  "fields": [
   "ts",
   "user",
   "host",
   "eid",
   "enc"
  ],
  "logic": {
   "where": [
    {
     "field": "eid",
     "op": "eq",
     "value": "4769"
    },
    {
     "field": "enc",
     "op": "eq",
     "value": "0x17"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Cuentas de servicio antiguas que aún usan RC4; algunas aplicaciones heredadas."
 },
 {
  "id": "SL-ATT-028",
  "t": [
   "T1486"
  ],
  "campos": [
   "eid",
   "file"
  ],
  "es": "Cifrado masivo de archivos: muchas creaciones con extensión de cifrado",
  "en": "Mass file encryption: many files with an encryption extension",
  "tactic": "impact",
  "severity": "Critical",
  "description": "Un mismo equipo crea muchos archivos con extensiones típicas de ransomware (.locked, .encrypted, .crypt, .enc) en pocos minutos.",
  "fields": [
   "ts",
   "host",
   "eid",
   "file"
  ],
  "logic": {
   "where": [
    {
     "field": "eid",
     "op": "eq",
     "value": "11"
    },
    {
     "field": "file",
     "op": "any_contains",
     "value": [
      ".locked",
      ".encrypted",
      ".crypt",
      ".enc"
     ]
    }
   ],
   "group_by": [
    "host"
   ],
   "window_min": 5,
   "min_count": 50
  },
  "false_positives": "Pocas: copias de seguridad que usan extensiones de este tipo son raras pero posibles."
 },
 {
  "id": "SL-ATT-029",
  "t": [
   "T1547.001"
  ],
  "campos": [
   "reg"
  ],
  "es": "Persistencia por clave Run del registro",
  "en": "Run-key persistence in the registry",
  "tactic": "persistence",
  "severity": "Medium",
  "description": "Se escribe una entrada en las claves Run o RunOnce, que hacen que un programa arranque con el sistema o con la sesión.",
  "fields": [
   "ts",
   "host",
   "eid",
   "reg"
  ],
  "logic": {
   "where": [
    {
     "field": "reg",
     "op": "contains",
     "value": "CurrentVersion\\Run"
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Software legítimo que se registra para arrancar; actualizadores."
 },
 {
  "id": "SL-ATT-030",
  "t": [
   "T1021.002"
  ],
  "campos": [
   "eid",
   "share"
  ],
  "es": "Acceso a recursos administrativos por SMB (ADMIN$ o C$)",
  "en": "Administrative share access over SMB (ADMIN$ or C$)",
  "tactic": "lateral-movement",
  "severity": "High",
  "description": "Una cuenta accede a un recurso administrativo oculto (ADMIN$ o C$) de otro equipo, lo que suele hacer una herramienta de movimiento lateral.",
  "fields": [
   "ts",
   "user",
   "host",
   "eid",
   "share"
  ],
  "logic": {
   "where": [
    {
     "field": "eid",
     "op": "in",
     "value": [
      "5140",
      "5145"
     ]
    },
    {
     "field": "share",
     "op": "any_contains",
     "value": [
      "ADMIN$",
      "C$"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Administración remota legítima y software de inventario o de respaldo."
 },
 {
  "id": "SL-ATT-031",
  "t": [
   "T1041"
  ],
  "campos": [
   "dest",
   "bytes"
  ],
  "es": "Transferencia grande hacia una IP externa",
  "en": "Large transfer to an external IP",
  "tactic": "exfiltration",
  "severity": "High",
  "description": "Una sola conexión saliente de 50 MB o más hacia una dirección pública, posible exfiltración de datos por el canal de comando y control o por HTTP.",
  "fields": [
   "ts",
   "ip",
   "dest",
   "bytes"
  ],
  "logic": {
   "where": [
    {
     "field": "dest",
     "op": "external_ip"
    },
    {
     "field": "bytes",
     "op": "gte",
     "value": 50000000
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Copias de seguridad en la nube, subidas legítimas de archivos grandes."
 },
 {
  "id": "SL-ATT-032",
  "t": [
   "T1560.001"
  ],
  "campos": [
   "proc"
  ],
  "es": "Archivado de datos con herramienta de compresión (posible preparación de exfiltración)",
  "en": "Archivado de datos con herramienta de compresión (posible preparación de exfiltración)",
  "tactic": "collection",
  "severity": "Medium",
  "description": "Un proceso de compresión o archivado (7z, rar, zip, tar o Compress-Archive) crea un archivo con los datos antes de sacarlos del equipo.",
  "fields": [
   "ts",
   "user",
   "host",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "7z.exe a",
      "7z a",
      "7za a",
      "rar a",
      "rar.exe a",
      "compress-archive",
      "zip -r",
      "tar -czf",
      "tar -cjf"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Copias de seguridad programadas, empaquetado de software o de informes por parte de administradores."
 },
 {
  "id": "SL-ATT-033",
  "t": [
   "T1098.004"
  ],
  "campos": [
   "proc"
  ],
  "es": "Clave SSH añadida a authorized_keys",
  "en": "Clave SSH añadida a authorized_keys",
  "tactic": "persistence",
  "severity": "High",
  "description": "Una clave pública SSH se escribe en authorized_keys o aparece en la línea de comandos, lo que permite volver a entrar sin contraseña.",
  "fields": [
   "ts",
   "user",
   "host",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "authorized_keys",
      "ssh-rsa ",
      "ssh-ed25519 "
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Alta de claves por administradores durante un despliegue aprobado."
 },
 {
  "id": "SL-ATT-034",
  "t": [
   "T1548.003"
  ],
  "campos": [
   "proc"
  ],
  "es": "Cambio en la configuración de sudo",
  "en": "Cambio en la configuración de sudo",
  "tactic": "privilege-escalation",
  "severity": "High",
  "description": "Se escribe o edita /etc/sudoers (o sus archivos en /etc/sudoers.d) para conceder privilegios sin pasar por la administración de cuentas.",
  "fields": [
   "ts",
   "user",
   "host",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "/etc/sudoers",
      "visudo"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Cambios aprobados de sudoers hechos con visudo por administradores."
 },
 {
  "id": "SL-ATT-035",
  "t": [
   "T1547.006"
  ],
  "campos": [
   "proc"
  ],
  "es": "Carga de módulo de kernel",
  "en": "Carga de módulo de kernel",
  "tactic": "persistence",
  "severity": "High",
  "description": "Un módulo del kernel se carga con insmod, modprobe o kextload. Los módulos se ejecutan con el máximo privilegio.",
  "fields": [
   "ts",
   "user",
   "host",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "insmod ",
      "modprobe ",
      "kextload"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Carga de drivers de hardware o de software de seguridad autorizado."
 },
 {
  "id": "SL-ATT-036",
  "t": [
   "T1553.001"
  ],
  "campos": [
   "proc"
  ],
  "es": "Eliminación de la marca de cuarentena de macOS",
  "en": "Eliminación de la marca de cuarentena de macOS",
  "tactic": "defense-impairment",
  "severity": "High",
  "description": "Se quita el atributo com.apple.quarantine de un archivo descargado, lo que evita la revisión de Gatekeeper.",
  "fields": [
   "ts",
   "user",
   "host",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "com.apple.quarantine",
      "xattr -c"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Instaladores internos firmados que se desbloquean deliberadamente."
 },
 {
  "id": "SL-ATT-037",
  "t": [
   "T1548.006"
  ],
  "campos": [
   "proc"
  ],
  "es": "Modificación de los permisos de privacidad de macOS (TCC)",
  "en": "Modificación de los permisos de privacidad de macOS (TCC)",
  "tactic": "privilege-escalation",
  "severity": "High",
  "description": "Se modifica la base TCC (TCC.db) o se restablecen sus permisos con tccutil. Así se concede acceso a cámara, micrófono, disco o accesibilidad.",
  "fields": [
   "ts",
   "user",
   "host",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "TCC.db",
      "tccutil reset"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Restablecimientos de permisos hechos por el soporte técnico."
 },
 {
  "id": "SL-ATT-038",
  "t": [
   "T1098"
  ],
  "campos": [
   "proc"
  ],
  "es": "Escritura directa en /etc/passwd, /etc/shadow o /etc/group",
  "en": "Escritura directa en /etc/passwd, /etc/shadow o /etc/group",
  "tactic": "persistence",
  "severity": "High",
  "description": "Un comando escribe o edita directamente los archivos de cuentas del sistema, sin pasar por las herramientas de administración de cuentas.",
  "fields": [
   "ts",
   "user",
   "host",
   "proc"
  ],
  "logic": {
   "where": [
    {
     "field": "proc",
     "op": "any_contains",
     "value": [
      "/etc/passwd",
      "/etc/shadow",
      "/etc/group"
     ]
    }
   ],
   "group_by": [],
   "window_min": 0,
   "min_count": 1
  },
  "false_positives": "Scripts de administración que editan cuentas en lote con herramientas conocidas."
 },
 {
  "id": "SL-ATT-039",
  "t": [
   "T1046",
   "T1595"
  ],
  "campos": [
   "action"
  ],
  "es": "Escaneo de puertos: un origen prueba muchos puertos de un mismo equipo",
  "en": "Escaneo de puertos: un origen prueba muchos puertos de un mismo equipo",
  "tactic": "discovery",
  "severity": "Medium",
  "description": "Una misma IP origen recibe bloqueos de firewall hacia muchos puertos distintos de un mismo equipo en pocos minutos. Es el patrón de un escaneo de puertos.",
  "fields": [
   "ts",
   "ip",
   "dest",
   "port",
   "action"
  ],
  "logic": {
   "where": [
    {
     "field": "action",
     "op": "contains",
     "value": "deny"
    }
   ],
   "group_by": [
    "ip",
    "dest"
   ],
   "window_min": 5,
   "min_count": 5,
   "distinct_field": "port",
   "min_distinct": 5
  },
  "false_positives": "Escáneres de vulnerabilidades autorizados; monitores que prueban varios puertos."
 }
];
