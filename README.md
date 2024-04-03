[![Review Assignment Due Date](https://classroom.github.com/assets/deadline-readme-button-24ddc0f5d75046c5622901739e7c5dd533143b0c8e959d652212380cedb1ea36.svg)](https://classroom.github.com/a/eS9QfXV0)
# Lab 5 : CEG 3400 Intro to Cyber Security

## Name:

### Task 1: Snort ICMP

Paste your snort log ICMP packet here (paste all data from a single ping packet).

```bash 
Packet
        sensor id: 0    event id: 78    event second: 1711989503
        packet second: 1711989503       packet microsecond: 782076
        linktype: 1     packet_length: 98
[    0] 12 C0 7B 64 70 75 12 58 ED B7 76 0D 08 00 45 00  ..{dpu.X..v...E.
[   16] 00 54 83 3B 00 00 40 01 07 FF AC 1F 58 49 82 6C  .T.;..@.....XI.l
[   32] 68 9A 00 00 3C 00 2E E2 03 44 00 E3 0A 66 00 00  h...<....D...f..
[   48] 00 00 C0 BD 07 00 00 00 00 00 10 11 12 13 14 15  ................
[   64] 16 17 18 19 1A 1B 1C 1D 1E 1F 20 21 22 23 24 25  .......... !"#$%
[   80] 26 27 28 29 2A 2B 2C 2D 2E 2F 30 31 32 33 34 35  &'()*+,-./012345
[   96] 36 37                                            67

(Event)
        sensor id: 0    event id: 79    event second: 1711989504        event microsecond: 783772
        sig id: 1000001 gen id: 1       revision: 1      classification: 0
        priority: 0     ip source: 130.108.104.154      ip destination: 172.31.88.73
        src port: 8     dest port: 0    protocol: 1     impact_flag: 0  blocked: 0
        mpls label: 0   vland id: 0     policy id: 0    appid:

```

* What does the rule action `alert` do?
* **ANS:** In Snort, the rule action alert is used to specify that Snort should generate an alert and
  log the packet details when the conditions of the rule are met. This means that when a packet matching
  the rule's criteria is detected,in this specific case the rule is ICMP traffic originating from any source
  IP address and heading to any destination. Whenever this condition is met, it triggers an alert with the
  message 'ICMP Packet found'. Snort will create an entry in the log file.
* In this scenario, why might we ***NOT*** want to use the `reject` or `drop` 
  rule actions?  Be sure to understand the scenario by reading task 1 instructions
  and be verbose in your answer!
* **ANS:** The entire purpose of creating a honeypot is to trap hackers, monitor their activities, record their
  messages, and observe how they operate so that countermeasures can be created for the real system. Using 'drop' or
  'reject' won't allow them to connect to the honeypot, which is designed to track their activities. If they are not
  allowed to connect, firstly, they will realize that the company is aware of them, and secondly, the whole reason for
  the company undertaking to track hacker activity and create countermeasures against them will be compromised, rendering
  the entire operation a failure.

---

### Task 2: Custom rules 

List all three of your new rules in `/etc/snort/rules/local.rules` here:

```bash
# $Id: local.rules,v 1.11 2004/07/23 20:15:44 bmc Exp $
# ----------------
# LOCAL RULES
# ----------------
# This file intentionally does not come with signatures.  Put your local
# additions here.

alert tcp any any -> any any (msg:"Traffic containing gizoogle.net"; content:"gizoogle.net"; sid:1000001; rev:1;)

alert tcp any any -> any any (msg:"Traffic containing lingscars.com"; content:"lingscars.com"; sid:1000002; rev:1;)

alert tcp any any -> any any (msg:"Traffic containing twitter.com"; content:"twitter.com"; sid:1000003; rev:1;)

```

* What is a zero-day attack?
* **ANS:** Zero-day attacks exploit software, hardware, or firmware vulnerabilities that have
  not yet been discovered or made known to the public. These attacks are dangerous because there
  are no patches or fixes for these kinds of bugs, which can be exploited by attackers, leaving the
  system highly exposed.
* Can Snort catch zero-day network attacks?  If not, why not?  If yes, how?
* **ANS:** The function of Snort is to record and analyze the packets going in and out. Zero-day attacks
  are those which have not yet been discovered, which means that there will be no defined malicious activity
  regarding that attack and it will not be added to the Snort database. As a result, it won't be able to detect
  the activity. However, as I mentioned before, the function is to analyze the packets. So, if it is programmed
  to flag any suspicious activity and it does flag some suspicious activity, you could manually analyze the activity
  and catch the attack with the help of Snort. But the drawback to this is that it will also sometimes flag purely
  legitimate activity.
* What commands/process did you use to test your rules?  Be verbose!
* **ANS:** The first step is to write the rules you want to add to Snort and then add them to the Snort file,
  which is by default named local.rules, from where Snort reads the rules.

  Then, you will restart Snort by using this command: `sudo service snort restart`. Once you run this command,
  Snort will be resetting, meaning it's implementing those rules which you added in the local.rules file.

  After this, you have to create network traffic that matches the rule you implemented. For example, for this
  rule `alert tcp any any -> any any (msg:"Traffic containing twitter.com"; content:"twitter.com"; sid:1000003; rev:1;)`,
  you have to create traffic that will correspond to the website twitter.com. You could do this by running this command
  `curl twitter.com`.

  After running this command, then you can read from the file named snort.log, which will be stored in /var/log/snort,
  and you can simply use this command to read the file `cat /var/log/snort/snort.log`. In the output, you will look for
  the SID id corresponding to your rule, which in this case will be 1000003. If you find that, this means that Snort was
  successfully able to read the packets from this website and recorded them in this file, and further, you can analyze
  all the data corresponding to this entry in the log file.

* Provide the snort logs for your tests in a separate file `task2.logs`

---

### Task 3: EC (20 points)

* What rule did you choose?

```bash
alert tcp $EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS (msg:"COMMUNITY SQL-INJECTION Diesel Joke Script Sql Injection attempt"; flow:to_server,established; uricontent:"/category.php"; nocase; uricontent:"id="; uricontent:"union"; nocase; uricontent:"select"; nocase; uricontent:"admin"; nocase; reference:bugtraq,18760; classtype:web-application-attack; sid:100000691; rev:2;)
```

* Describe the rule in detail (I purposely left formatting help out, be creative and make good use of markdown)!
 
* **Rule Breakdown:**

* **alert:** Generates an alert when the conditions of this rule are met.

* **tcp:** Specifies that this rule applies to TCP traffic, which is the
  main protocol for HTTPS traffic as well.

* **$EXTERNAL_NET any -> $HTTP_SERVERS $HTTP_PORTS:** Describes the traffic flow.
  In this case, $EXTERNAL_NET refers to all traffic coming from external networks
  from any port to the HTTP servers, which is represented by $HTTP_SERVERS, to HTTP
  ports represented by $HTTP_PORTS.

* **msg:"COMMUNITY SQL-INJECTION Diesel Joke Script SQL Injection attempt:"** Is the message
  that will be displayed when this rule is triggered.

* **flow:to_server,established;:** Ensures that the rule only targets sessions whose connection
  is established.

* **uricontent:"id="; uricontent:"union"; uricontent:"select"; uricontent:"admin"; nocase**;: In
  my opinion, is the main aspect of this rule because it decides which traffic to notice.
  In this case, all the traffic containing strings like "union", "select", "admin" will be
  monitored.

* **classtype:web-application-attack:** Tells us which type of attack this is, which helps in
  organizing and naming the rules.

* **sid:100000691; rev:2;:** Is the ID for the rule, with "rev" indicating how many times this
  rule has been revised; in this case, it has been revised twice.

* Describe what the rule is intended to detect and why someone might want this rule active.

* **ANS:** The intention behind this rule is to identify attempts at exploiting a 
  vulnerability related to SQL Injection found in a script known as "Diesel Joke,". The exploit
  involves attackers manipulating the 'id' parameter with SQL commands like 'union' and 'select'
  to gain unauthorized access or alter database  contents, including attempts to retrieve admin
  details.
  
  This rule should be active because you would want to know if someone is trying to access the
  data or gain control over your SQL server using these commands. If someone is attempting this,
  you could try to stop it or take timely action, which can reduce the damage done.
