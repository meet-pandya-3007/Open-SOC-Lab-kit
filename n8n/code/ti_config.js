// SOC-05 / CONFIG: daily threat-intel sync from ThreatFox (abuse.ch) into a Wazuh CDB list
const CONFIG = {
  wazuh_api_url: 'https://192.168.56.10:55000',
  list_name: 'threatfox-ips',  // must match <list>etc/lists/threatfox-ips</list> in ossec.conf
  days: 7,                     // ThreatFox allows 1-7
  restart_manager: true,       // Wazuh 4.x loads CDB lists at start; a restart applies the new list
  telegram_chat_id: 'REPLACE_ME',
};
return [{ json: { cfg: CONFIG } }];
