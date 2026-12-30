I configured Wazuh File Integrity Monitoring (FIM) to continuously monitor `/opt/scripts` in real time.

I added the following line under `<syscheck>` in `/var/ossec/etc/ossec.conf`:

```xml
<directories check_all="yes" report_changes="yes" whodata="yes">/opt/scripts</directories>
```

This enables Wazuh to monitor all scripts