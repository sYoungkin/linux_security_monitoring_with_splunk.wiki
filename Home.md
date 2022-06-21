# The Current Landscape

## Sysmon for Linux

[[Add-on for Linux Sysmon | Splunkbase](https://splunkbase.splunk.com/app/6176/)](https://splunkbase.splunk.com/app/6176/)

## Application Focused

[[Monitoring Linux - Metrics and Logs Forwarding | Splunkbase](https://splunkbase.splunk.com/app/4768/)](https://splunkbase.splunk.com/app/4768/)

## Observability Oriented

[[Splunk Add-on for Linux | Splunkbase](https://splunkbase.splunk.com/app/3412/)](https://splunkbase.splunk.com/app/3412/)

## Observability & Security

[[Splunk Add-on for Unix and Linux | Splunkbase](https://splunkbase.splunk.com/app/833/)](https://splunkbase.splunk.com/app/833/)

## Security Focused

[[Linux Secure Technology Add-On | Splunkbase](https://splunkbase.splunk.com/app/3476/)](https://splunkbase.splunk.com/app/3476/)

## Linux Auditd

[[Linux Auditd | Splunkbase](https://splunkbase.splunk.com/app/2642/)](https://splunkbase.splunk.com/app/2642/)

## Feature Comparison

![*Which solution should we use?*](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/ed9aa0cd-610b-4444-8049-28c6e0273c62/Linux_Security_Monitoring.png)

*Which solution should we use?*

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

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/fd845c59-1d2c-44e6-9523-57a9265722c2/Untitled.png)

This is because we have not specified in the audit rules any conditions for auditd to actively monitor. Opening the file `/etc/audit/rules.d/audit.rules`, we can add the following:

```bash
-w /usr/sbin/arp -p x -k T1016_network_discovery
# -w /sbin/ip has symlink: /sbin/ip -> /bin/ip*
-w /bin/ip -p x -k T1016_network_discovery
-w /bin/netstat -p x -k T1016_network_discovery
-w /sbin/ifconfig -p x -k T1016_network_discovery
```

Note here that `/sbin/ip` has a symlink to another location, although the `which` command specified this binary. The final binary must be given in the `audit.rules`. Executing the script again, we now see many Splunk events and the name of each command given the `a0` field:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/cf337952-2a11-435f-bed4-b7643c578a10/Untitled.png)

Heading over to the Auditd App we can examine some interesting dashboards for these events. For example, in the System Call dashboard we see some visualizations to these recent events:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/63464720-d7ac-4821-b55f-d5a34110d3d3/Untitled.png)

When using a different SIEM app, such as Splunk Enterprise Security, the Correlation Events table is the most important visualization. It not only gives a great overview of what has happened on system which Auditd has successfully logged, but it also provides a basis for the correlation search logic which will be built in the Splunk ES context:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/f71c066f-03e6-491d-a6d4-b8d41b410175/Untitled.png)

Further audit rules for this use case that could be helpful:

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

[[atomic-red-team/T1016.md at master · redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1016/T1016.md#atomic-test-3---system-network-configuration-discovery)](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1016/T1016.md#atomic-test-3---system-network-configuration-discovery)

[[System Network Configuration Discovery](https://attack.mitre.org/techniques/T1016/)](https://attack.mitre.org/techniques/T1016/)

### SAUL Monitoring

When the above script is executed now on a system running SAUL and not Auditd, there are no results for the following search:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/3a8db30d-5220-4205-9a6b-847a7091835b/Untitled.png)

Instead, in the last fifteen minutes, only the use of setfacl and restarting Splunk have been logged, but nothing to do with the discovery script that was executed:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/e7973796-5cfc-4715-b79e-0a9707cf259c/Untitled.png)

Thus, if we want to detect system network configuration discovery, it seems this TA alone will not be sufficient.

## T1003.008 - ****/etc/passwd and /etc/shadow****

Dumping the contents of these files can allow for password cracking. In the case of hashed passwords, one could could a rainbow table to discover the password by finding the corresponding hash from a known base of clear text passwords. John the Ripper also contains the capability for password cracking, using `unshadow` with `/etc/passwd` and `/etc/shadow`****.****

[[OS Credential Dumping: /etc/passwd and /etc/shadow](https://attack.mitre.org/techniques/T1003/008/)](https://attack.mitre.org/techniques/T1003/008/)

[[atomic-red-team/T1003.008.md at master · redcanaryco/atomic-red-team](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.008/T1003.008.md)](https://github.com/redcanaryco/atomic-red-team/blob/master/atomics/T1003.008/T1003.008.md)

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

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/b237cbe9-159a-453a-9f00-46a4faa4a78c/Untitled.png)

In the App we get a view of the transaction:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/c3129377-c444-4e38-8979-14f6bf556c9f/Untitled.png)

**Test 2**:

Monitored events:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/2142ee41-2595-4c4c-9e0c-2a1ab1e8db4e/Untitled.png)

False positives with running Splunk process (not sure what this is…):

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/68296f41-a452-4a14-ba35-aaa43efd954f/Untitled.png)

**Test 3**:

After running the bash script, we get the following events:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/b6701fc2-3ff2-4269-885a-0da623beac2c/Untitled.png)

Transaction:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/6f21fdd9-68f4-40cf-88d6-4c54b4b9e975/Untitled.png)

Similar false positives as before and with `cron` jobs.

### SAUL Monitoring

**Test 1**:

Here we do see an event from credential dumping:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/f5a64539-7fbc-46ab-ba4e-577f4a367e84/Untitled.png)

From the field COMMAND it is clear that someone had read the shadow file. The reason this event is logged is because `sudo` was necessary in order to read the hashed passwords. This writes an entry in the `auth.log`. 

**Test 2**:

Nothing is logged and read from the monitored inputs.

**Test 3**:

Just as in Test 1, this event is logged because `sudo` was required to read `shadow`:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/8016701a-76da-45fe-a940-9ece8e0c6c0c/Untitled.png)

## SAUL + Auditd Consideration

Here we will use an additional instance to setup Splunk with Splunk Add-On for Unix and Linux (SAUL) just as before, but we will install and configure auditd as well. Since SAUL has a monitoring input on `/var/log`, the `audit.log` will be monitored. In fact, we need not install the Auditd TA. SAUL has the following stanza in the `props.conf` already for handling the log parsing:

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

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/f581f0ed-d020-4203-9ef7-4885bc6ec86b/Untitled.png)

Note: similar false positives as before.

### Use Case 2: Credential Dumping

**Test 1**:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/7c4e2d06-1473-4182-a891-6e37b4f1e948/Untitled.png)

**Test 2**:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/b3d5ff04-7b52-4d65-a36b-e15c68326e2e/Untitled.png)

**Test 3**:

![Untitled](https://s3-us-west-2.amazonaws.com/secure.notion-static.com/25be4c59-689f-4b50-bd19-877dc35abcea/Untitled.png)

# Pros and Cons

## Auditd

**Pros**

- Easy to install
- Helpful App for SOC overview and building correlation searches
- Granular, “use case based” configuration
- Logs only what you need for specific use cases

**Cons**

- For more complex use cases, a deeper understanding of Linux needed and is more time-consuming to construct and test the rules
- No “out-of-the-box” logging: risk of missing something you weren’t looking for

**Pro/Cons?**

- No way (as far as I know) to get observability data out of it
- Not supported by Splunk

## SAUL

**Pros**

- Can ingest `audit.log` and parse the events without needing the Auditd TA
- Observability with elegant dashboards in App
- Can work with auditd with built in `linux_audit` sourcetype in `props.conf`

**Cons**

- No granular logging, i.e., not a “use case based” approach
- Default monitoring inputs potentially misses A LOT of things we need to detect