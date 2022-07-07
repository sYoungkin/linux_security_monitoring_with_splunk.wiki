# Linux Security Monitoring with Splunk

# The Current Landscape

## Sysmon for Linux
Add-on for Linux Sysmon
https://splunkbase.splunk.com/app/6176/

## Application Focused
Monitoring Linux - Metrics and Logs Forwarding
https://splunkbase.splunk.com/app/4768/

## Observability Oriented
Splunk Add-on for Linux
https://splunkbase.splunk.com/app/3412/

## Observability & Security
Splunk Add-on for Unix and Linux
https://splunkbase.splunk.com/app/833/

## Security Focused
Linux Secure Technology Add-on
https://splunkbase.splunk.com/app/3476/

## Linux Auditd
Linux Auditd
https://splunkbase.splunk.com/app/2642/

# Demo Use Cases

## T1016 - System Network Configuration Discovery

Adversaries my use certain utilities to discover network configurations and settings. This may include IP and MAC addresses, interfaces configurations, open ports, etc.

For this use case we will use the following script to conduct network configuration discovery and trigger alerts in Splunk:

```bash
# .sh script
if [ -x "$(command -v arp)" ]; then arp -a; else echo "arp is missing from the machine. skipping..."; fi;
if [ -x "$(command -v ifconfig)" ]; then ifconfig; else echo "ifconfig is missing from the machine. skipping..."; fi;
if [ -x "$(command -v ip)" ]; then ip addr; else echo "ip is missing from the machine. skipping..."; fi;
if [ -x "$(command -v netstat)" ]; then netstat -ant | awk '{print $NF}' | grep -v '[a-z]' | sort | uniq -c; else echo "netstat is missing from the machine. skipping..."; fi;
```

### Auditd Monitoring

After executing the script, we see that there are no log events generated:

![image](https://user-images.githubusercontent.com/102901325/174804712-6614114a-fbaa-4360-8f73-35e6447c3c76.png)

This is because we have not specified in the audit rules any conditions for auditd to actively monitor. Opening the file `/etc/audit/rules.d/audit.rules`, we can add the following:

```bash
-w /usr/sbin/arp -p x -k T1016_network_discovery
# -w /sbin/ip has symlink: /sbin/ip -> /bin/ip*
-w /bin/ip -p x -k T1016_network_discovery
-w /bin/netstat -p x -k T1016_network_discovery
-w /sbin/ifconfig -p x -k T1016_network_discovery
```

Note here that `/sbin/ip` has a symlink to another location, although the `which` command specified this binary. The final binary must be given in the `audit.rules`. Executing the script again, we now see many Splunk events and the name of each command given in the `a0` field:

![image](https://user-images.githubusercontent.com/102901325/174804771-1bc22fa0-db7d-441e-9fd6-2883a9683157.png)

In the Auditd App, there are several built-in dashboards. For example, in the System Call dashboard we see some visualizations for these recent events:

![image](https://user-images.githubusercontent.com/102901325/174804808-b6ca9eb4-9e24-40bb-b29c-9241cced9551.png)

When using a different SIEM app, such as Splunk Enterprise Security, the Correlation Events table is the most useful visualization. It not only gives an overview of what has happened on system, which Auditd has successfully logged, but it also provides a basis for the correlation search logic which can be built in the Splunk ES context:

![image](https://user-images.githubusercontent.com/102901325/174804847-df4a59ff-0a80-4f51-8268-ec9ffaf6a51d.png)

Further audit rules for this use case that may be helpful:

```bash
-w /usr/bin/ping -p x -k recon
-w /usr/bin/curl -p x -k recon
-w /usr/sbin/dhclient -p x -k recon
-w /usr/sbin/ethtool -p x -k recon 
-w /usr/sbin/ifstat -p x -k recon
-w /usr/sbin/ifconfig -p x -k recon
-w /usr/sbin/ifup -p x -k recon
-w /usr/sbin/ifdown -p x -k recon
-w /usr/bin/ip -p x -k recon
# /sbin/ip -> /bin/ip
-w /usr/bin/routel -p x -k recon
-w /usr/bin/routef -p x -k recon
-w /usr/bin/ss -p x -k recon
# ss in /usr/bin/
-w /usr/bin/ssh -p x -k recon
-w /usr/bin/tracepath -p x -k recon
-w /usr/bin/netstat -p x -k recon
-w /usr/sbin/traceroute -p x -k recon
# traceroute -> /etc/alternatives/traceroute.sbin
-w /etc/alternatives/traceroute.sbin -p x -k recon
# /etc/alternatvies/traceroute.sbin -> /usr/bin/traceroute.db
-w /usr/bin/traceroute.db -p x -k recon
-w /usr/bin/mtr -p x -k recon
-w /usr/sbin/arp -p x -k recon
```

Atomic-red-team
https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1016/T1016.md#atomic-test-3---system-network-configuration-discovery

MITRE
System Network Configuration Discovery https://attack.mitre.org/techniques/T1016/

### SAUL Monitoring

When the above script is executed now on a system running SAUL and not Auditd, there are no results for the following search:

![image](https://user-images.githubusercontent.com/102901325/174804900-74aa6848-bd85-4f0e-9128-7097bbdf4657.png)

Instead, in the last fifteen minutes, only the use of setfacl and restarting Splunk have been logged, but nothing to do with the discovery script that was executed:

![image](https://user-images.githubusercontent.com/102901325/174804931-80bb912d-2b99-4c95-b747-e02277ff12da.png)

Thus, if we want to detect system network configuration discovery, it seems this TA alone will not be sufficient.

## T1003.008 - ****/etc/passwd and /etc/shadow****

Dumping the contents of these files can allow for password cracking. In the case of hashed passwords, one could could a rainbow table to discover the password by finding the corresponding hash from a known base of clear text passwords. John the Ripper also contains the capability for password cracking, using `unshadow` with `/etc/passwd` and `/etc/shadow`****.****

MITRE
OS Credential Dumping: /etc/passwd and /etc/shadow https://attack.mitre.org/techniques/T1003/008/

Atomic-red-team 
https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.008/T1003.008.md

### Auditd Monitoring

In order to detect read or write to the these files, the following audit rules can be added:

```bash
-w /etc/passwd -p r -k passwd_read
-w /etc/passwd -p wa -k passwd_write
-w /etc/shadow -p r -k shadow_read
-w /etc/shadow -p wa -k shadow_write
```

We can monitor the events generated and ingested in Splunk for the following tests:

```bash
# Test 1
sudo cat /etc/shadow > sys_pwds

# Test 2
cat /etc/passwd > sys_accs

# Test 3: bash script
function testcat(){ echo "$(< $1)"; }
testcat /etc/passwd > credential_dump
testcat /etc/shadow >> credential_dump
# execute with
sudo bash credential_access.sh
```

**Test 1**

Searching for the key, we see the logged credential dump:

![image](https://user-images.githubusercontent.com/102901325/174804984-4beef8ca-a560-440d-bbdc-3bfaba74e6ac.png)

In the App we get a view of the transaction:

![image](https://user-images.githubusercontent.com/102901325/174805002-ad1f9ff3-d90e-434f-b170-c815ac66abd5.png)

**Test 2**:

Monitored events:

![image](https://user-images.githubusercontent.com/102901325/174805039-a3c35d77-bc89-456f-b4ba-4023d7429a14.png)

False positives with running Splunk process (not sure what this is…):

![image](https://user-images.githubusercontent.com/102901325/174805058-07d2f9a4-5035-405d-aec4-7319fa656520.png)

**Test 3**:

After running the bash script, we get the following events:

![image](https://user-images.githubusercontent.com/102901325/174805087-2750e655-c03f-42e2-8716-b960c1603601.png)

Transaction:

![image](https://user-images.githubusercontent.com/102901325/174805111-211e4541-f993-459e-877f-582b2ce8681a.png)

Similar false positives as before and with `cron` jobs.

### SAUL Monitoring

**Test 1**:

Here we do see an event from credential dumping:

![image](https://user-images.githubusercontent.com/102901325/174805148-f88914a5-d21f-45d8-9adf-8abb8dee83ac.png)

From the field COMMAND it is clear that someone had read the shadow file. The reason this event is logged is because `sudo` was necessary in order to read the hashed passwords. This writes an entry in the `auth.log`. 

**Test 2**:

Nothing is logged and read from the monitored inputs.

**Test 3**:

Just as in Test 1, this event is logged because `sudo` was required to read `shadow`:

![image](https://user-images.githubusercontent.com/102901325/174805199-f914dea7-b836-4e2c-92b3-e9348a01843a.png)

## SAUL + Auditd Consideration

Here we will use an additional instance to set up Splunk with Splunk Add-On for Unix and Linux (SAUL) just as before, but we will install and configure auditd as well. Since SAUL has a monitoring input on `/var/log`, the `audit.log` will be monitored. In fact, we need not install the Auditd TA. SAUL has the following stanza in the `props.conf` already for handling the log parsing:

```bash
[linux_audit]
REPORT-command = command_for_linux_audit
EVAL-status = if('res'=="failed","failure",'res')
FIELDALIAS-object = id as object
FIELDALIAS-dvc = hostname as dvc
FIELDALIAS-dest = hostname as dest
FIELDALIAS-object_id = id as object_id
EVAL-op = if(op=="PAM:authentication", res, op)
EVAL-vendor_product = if(isnull(vendor_product), "nix", vendor_product)
LOOKUP-action = nix_linux_audit_action_lookup op OUTPUT action,object_category
EVAL-object_attrs= case(type=="ADD_USER" OR type=="USER_MGMT" OR type=="DEL_USER",grp)
EVAL-app = "nix"
EVAL-change_type = "AAA"
EVAL-object = if((type="GRP_MGMT" OR type="DEL_GROUP" or type=="ADD_GROUP") AND isnotnull('grp'),'grp','object')
EVAL-user = case((type=="ADD_USER" OR type=="USER_MGMT" OR type=="DEL_USER" OR type=="USER_CMD") AND isnull('user'),'id',(type=="GRP_MGMT" OR type=="DEL_GROUP" or type=="ADD_GROUP") AND uid=="0" AND isnull('user'),"root", type=="USER_AUTH",'acct',isnull('user'),'uid',true(),'user')
EVAL-user_name = case((type=="ADD_USER" OR type=="USER_MGMT" OR type=="DEL_USER" OR type=="USER_CMD") AND isnull('user'),'id',(type=="GRP_MGMT" OR type=="DEL_GROUP" or type=="ADD_GROUP") AND uid=="0" AND isnull('user'),"root", type=="USER_AUTH",'acct',isnull('user'),'uid',true(),'user')
EVAL-user_id = if(type=="GRP_MGMT" OR type=="DEL_GROUP" or type=="ADD_GROUP" ,'uid','id')
EVAL-src_user = case((type=="ADD_USER" OR type=="USER_MGMT" OR type=="DEL_USER" OR type=="USER_AUTH" ) AND uid=="0" ,"root",type=="ADD_USER" OR type=="USER_MGMT" OR type=="DEL_USER" OR type=="USER_AUTH",'uid',true(),'src_user')
EVAL-src_user_name = case((type=="ADD_USER" OR type=="USER_MGMT" OR type=="DEL_USER" OR type=="USER_AUTH" ) AND uid=="0" ,"root",type=="ADD_USER" OR type=="USER_MGMT" OR type=="DEL_USER" OR type=="USER_AUTH",'uid',true(),'src_user')
EVAL-src_user_id = if(type=="ADD_USER" OR type=="USER_MGMT" OR type=="DEL_USER" OR type=="USER_AUTH" ,'uid','src_user_id')
EVAL-reason = if(type="USER_AUTH" AND (res=="failed" OR res=="failure"),"other",'reason')
```

### Use Case 1: System Network Configuration Discovery

Execution of the network_discovery script has been successfully detected:

![image](https://user-images.githubusercontent.com/102901325/174805254-83472c8b-c41f-46ea-afef-f79fa56c303b.png)

Note: similar false positives as before.

### Use Case 2: Credential Dumping

**Test 1**:

![image](https://user-images.githubusercontent.com/102901325/174805279-ee6dc591-8075-4fe7-9890-ffaf16a3a5df.png)

**Test 2**:

![image](https://user-images.githubusercontent.com/102901325/174805292-a6cc830f-9401-4bfa-888f-a398717460e5.png)

**Test 3**:

![image](https://user-images.githubusercontent.com/102901325/174805304-e039d9cc-23fe-4763-b6cd-88006a27da4f.png)

# Splunk Add-On for Linux (SAL)

SAL works with Auditd as it has pre-built `props.conf` settings which normalizes the fields to CIM. Change, Authentication, and Endpoint datamodels are covered.

`[source::.../var/log/audit/audit.log(.\d+)?]`
`sourcetype = linux:audit`

`[linux:audit]`
`category = Operating System`
`description = Audit events from linux host using monitoring audit logs`
`SHOULD_LINEMERGE = false`
`TIME_PREFIX = msg=audit\(`
`TIME_FORMAT = %s.%3N`
`MAX_TIMESTAMP_LOOKAHEAD = 12`
`FIELDALIAS-subj = subj AS subject`
`FIELDALIAS-obj = obj AS object`
`REPORT-event_id = event_id`
`REPORT-op = op`
`REPORT-subject = subject`
`REPORT-object = object`

`EVAL-vendor_product = "Linux Audit"`
`FIELDALIAS-host = host AS dest`

`# DM Endpoint.Processes`
`EVAL-process = if(type=="USER_CMD" AND isnotnull(cmd), if(match(cmd,"^[0-9A-F]+$"),urldecode(replace(cmd,"([0-9A-F]{2})","%\1")),cmd), fillnull)`
`EVAL-process_current_directory = if(type=="USER_CMD" AND isnotnull(cwd), cwd, fillnull)`
`EVAL-process_id = if(type=="USER_CMD" AND isnotnull(pid), pid, fillnull)`
`EVAL-process_path = mvindex(split(if(match(cmd,"^[0-9A-F]+$"),urldecode(replace(cmd,"([0-9A-F]{2})","%\1")),cmd)," "),0)`
`EVAL-process_exec = mvindex(split(if(match(cmd,"^[0-9A-F]+$"),urldecode(replace(cmd,"([0-9A-F]{2})","%\1")),cmd)," "),0)`
`EVAL-process_name =  mvindex(split(mvindex(split(if(match(cmd,"^[0-9A-F]+$"),urldecode(replace(cmd,"([0-9A-F]{2})","%\1")),cmd)," "),0),"/"),-1)`

`# # DM Authentication:Authentication`
`EVAL-src = if(type IN ("LOGIN", "USER_LOGIN", "USER_START", "CRED_ACQ") AND isnotnull(hostname) AND hostname!="?", hostname, fillnull)`
`EVAL-src_ip = if(type IN ("LOGIN", "USER_LOGIN", "USER_START", "CRED_ACQ") AND isnotnull(addr) AND addr!="?", addr, fillnull)`
`EVAL-signature = if(type IN ("LOGIN", "USER_LOGIN", "USER_START", "CRED_ACQ") AND isnotnull(type), type, fillnull)    `
`EVAL-signature_id = if(type IN ("LOGIN", "USER_LOGIN", "USER_START", "CRED_ACQ") AND isnotnull(event_id), event_id, fillnull)`
`EVAL-app = if(type IN ("LOGIN", "USER_LOGIN", "USER_START", "CRED_ACQ") AND isnotnull(exe), exe, fillnull)`
`EVAL-reason = if(type IN ("USER_LOGIN") AND isnotnull(acct) AND match(acct,"^[0-9A-F]+$"), mvindex(split(mvindex(split(urldecode(replace(acct,"([0-9A-F]{2})","%\1")),"("),1),")"),0), fillnull)`
`EVAL-src_user = if(type IN ("USER_START") AND isnotnull(AUID), AUID, fillnull)`
`EVAL-src_user_id = if(type IN ("USER_START") AND isnotnull(auid), auid, fillnull)`

`# DM Change:Account_Management`
`EVAL-change_type = if(type IN ("ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "USER_ACCT", "ADD_USER", "DEL_USER", "USER_MGMT", "USER_CHAUTHTOK"), "AAA", fillnull)`
`EVAL-command = if(type IN ("ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "USER_ACCT", "ADD_USER", "DEL_USER", "USER_MGMT", "USER_CHAUTHTOK") AND isnotnull(exe), exe, fillnull)`
`EVAL-dvc = if(type IN ("ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "USER_ACCT", "ADD_USER", "DEL_USER", "USER_MGMT", "USER_CHAUTHTOK") AND isnotnull(dest), dest, fillnull)`
`EVAL-result = if(type IN ("ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "USER_ACCT", "ADD_USER", "DEL_USER", "USER_MGMT", "USER_CHAUTHTOK") AND isnotnull(res), res, fillnull)`
`EVAL-status = if(type IN ("ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "USER_ACCT", "ADD_USER", "DEL_USER", "USER_MGMT", "USER_CHAUTHTOK") AND isnotnull(res), res, fillnull)`
`EVAL-object_id = if(type IN ("ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "USER_ACCT", "ADD_USER", "DEL_USER", "USER_MGMT", "USER_CHAUTHTOK") AND isnotnull(id), id, fillnull)`
`EVAL-linux_ev_ch_mgmt_user = if(type IN ("ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "USER_ACCT", "ADD_USER", "DEL_USER", "USER_MGMT", "USER_CHAUTHTOK") AND isnotnull(AUID), AUID, if(type IN ("ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "USER_ACCT", "ADD_USER", "DEL_USER", "USER_MGMT", "USER_CHAUTHTOK") AND isnotnull(aiud), aiud, fillnull))`
`EVAL-user_name = case(type IN ("ADD_GROUP") AND isnotnull(AUID), AUID, type IN ("ADD_GROUP") AND isnotnull(auid), auid, type IN ("DEL_GROUP") AND isnotnull(AUID), AUID, type IN ("DEL_GROUP") AND isnotnull(auid), auid, type IN ("ADD_USER") AND isnotnull(acct), acct, type IN ("DEL_USER") AND isnotnull(ID), ID, type IN ("GRP_MGMT") AND isnotnull(AUID), AUID, type IN ("GRP_MGMT") AND isnotnull(auid), auid, type IN ("USER_ACCT") AND isnotnull(AUID), AUID, type IN ("USER_ACCT") AND isnotnull(auid), auid, ((type=="USER_MGMT" AND op=="deleting-user-from-group") OR (type=="DEL_USER" AND op=="deleting user from group")) AND isnotnull(ID), ID,((type=="USER_MGMT" AND op=="add-user-to-group") OR (type=="ADD_USER" AND op=="adding user to group")) AND isnotnull(acct), acct,((type=="USER_MGMT" AND op=="changing-uid") OR (type=="USER_CHAUTHTOK" AND op=="changing uid")) AND isnotnull(AUID), AUID,((type=="USER_MGMT" AND op=="changing-uid") OR (type=="USER_CHAUTHTOK" AND op=="changing uid")) AND isnotnull(auid), auid, 1=1, fillnull)`
`EVAL-object = case(type IN ("USER_ACCT") AND isnotnull(acct), acct, ((type=="USER_MGMT" AND op=="add-user-to-group") OR (type=="ADD_USER")) AND isnotnull(acct), acct, ((type=="USER_MGMT" AND op=="deleting-user-from-group") OR (type=="DEL_USER")) AND isnotnull(ID), ID, type IN ("DEL_GROUP") AND isnotnull(ID), ID,  type IN ("ADD_GROUP") AND isnotnull(ID), ID,  type IN ("GRP_MGMT") AND isnotnull(ID), ID, 1=1, fillnull)`
`EVAL-object_category = case(type IN ("ADD_GROUP", "DEL_GROUP", "GRP_MGMT", "USER_ACCT"), "group", type IN ("ADD_USER", "DEL_USER", "USER_MGMT", "USER_CHAUTHTOK"), "user", 1=1, fillnull)`
`EVAL-src_user_name = if(type IN ("ADD_USER", "DEL_USER", "USER_MGMT", "USER_CHAUTHTOK") AND isnotnull(AUID), AUID, fillnull)`

`# DM Authentication:Authentication, DM Endpoint.Processes, DM Change:Account_Management`
`EVAL-action = case(type=="USER_CMD" AND (res=="success" OR res=="1"), "allowed", type IN ("LOGIN", "USER_LOGIN", "USER_START", "CRED_ACQ") AND (res=="success" OR res=="1"), "success", type IN ("LOGIN", "USER_LOGIN", "USER_START", "CRED_ACQ") AND (res=="failed" OR res=="0"), "failure", (type IN ("GRP_MGMT", "USER_ACCT", "USER_CHAUTHTOK", "USER_MGMT") OR ((type=="DEL_USER" AND op=="deleting user from group") OR (type=="ADD_USER" AND op=="adding user to group"))) AND (res=="success" OR res=="1"), "modified", type IN ("DEL_USER", "DEL_GROUP") AND (res=="success" OR res=="1"), "deleted", type IN ("ADD_GROUP", "ADD_USER") AND (res=="success" OR res=="1"), "created", 1=1, fillnull)`

`# DM Authentication:Authentication, DM Endpoint.Processes`
`EVAL-user_id = case(type IN ("USER_CMD") AND isnotnull(auid), auid, type IN ("USER_START") AND isnotnull(acct), fillnull ,type IN ("USER_START") AND isnotnull(uid), uid, type IN ("LOGIN", "USER_LOGIN", "CRED_ACQ") AND isnotnull(auid), auid, 1=1, fillnull)`
`EVAL-user = case(type=="USER_CMD" AND isnotnull(AUID), AUID, type IN ("USER_LOGIN", "LOGIN") AND isnotnull(AUID), AUID, type IN ("USER_START") AND isnotnull(acct), acct, type IN ("ADD_GROUP") AND isnotnull(AUID), AUID, type IN ("ADD_GROUP") AND isnotnull(auid), auid, type IN ("DEL_GROUP") AND isnotnull(AUID), AUID, type IN ("DEL_GROUP") AND isnotnull(auid), auid, type IN ("ADD_USER") AND isnotnull(acct), acct, type IN ("DEL_USER") AND isnotnull(ID), ID, type IN ("GRP_MGMT") AND isnotnull(AUID), AUID, type IN ("GRP_MGMT") AND isnotnull(auid), auid, type IN ("USER_ACCT") AND isnotnull(AUID), AUID, type IN ("USER_ACCT") AND isnotnull(auid), auid, ((type=="USER_MGMT" AND op=="deleting-user-from-group") OR (type=="DEL_USER" AND op=="deleting user from group")) AND isnotnull(ID), ID,((type=="USER_MGMT" AND op=="add-user-to-group") OR (type=="ADD_USER" AND op=="adding user to group")) AND isnotnull(acct), acct,((type=="USER_MGMT" AND op=="changing-uid") OR (type=="USER_CHAUTHTOK" AND op=="changing uid")) AND isnotnull(AUID), AUID,((type=="USER_MGMT" AND op=="changing-uid") OR (type=="USER_CHAUTHTOK" AND op=="changing uid")) AND isnotnull(auid), auid, 1=1, fillnull)  `

# Pros and Cons

## Auditd

**Pros**

- Easy to install
- Helpful App for SOC overview and building correlation searches
- Granular, “use case based” configurations
- Logs only what you need for specific use cases

**Cons**

- For more complex use cases, a deeper understanding of Linux needed and is more time-consuming to construct and test the rules
- No “out-of-the-box” logging: risk of missing something you weren’t looking for

**Pro/Cons?**

- Not built for observability data 
- Not supported by Splunk

## SAUL

**Pros**

- Can ingest `audit.log` and parse the events without needing the Auditd TA
- Observability data ingestion with rudimentary dashboards in App
- Can work with auditd with built-in `linux_audit` sourcetype in `props.conf`

**Cons**

- No granular logging, i.e., not a “use case based” approach
- Default monitoring inputs potentially miss things we want to actually detect