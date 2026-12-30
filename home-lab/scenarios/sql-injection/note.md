I configured Wazuh File Integrity Monitoring (FIM) to continuously monitor `/opt/scripts` in real time.

I added the following line under `<syscheck>` in `/var/ossec/etc/ossec.conf`:

```xml
<directories check_all="yes" report_changes="yes" whodata="yes">/opt/scripts</directories>
```

This allows Wazuh to track file attributes (`check_all`), log text modifications (`report_changes`), and identify the user and process behind each change in real time (`whodata`). After saving the configuration, I restarted the `wazuh-agent` service to apply the changes.