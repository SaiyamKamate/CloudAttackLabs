# ShopCloud on AWS EC2, reached through an SSH-over-SSM tunnel

How to run the existing standalone ShopCloud on an EC2 instance in your **sandbox** AWS account and connect it to CloudAttackLab as a **registered target**, without exposing it to the internet. This is milestone M3 of the mini-project. Demonstration 3 ([docs/demos/ec2-shopcloud.md](demos/ec2-shopcloud.md)) runs demonstrations 1 and 2 against it.

**Status:** this guide was written and its tooling tested on 6 December 2026. Demonstration 3 was run against a ShopCloud on EC2 on 9 December 2026; its run reports are in [`evidence/m3/`](../evidence/m3/) and summarised in [docs/demos/ec2-shopcloud.md](demos/ec2-shopcloud.md). Those reports record the platform side only, not the AWS steps below, so they do not confirm every step of this guide. That run registered the target as `http://127.0.0.1:8090`, not the `127.0.0.2:8090` used here. `http_method_abuse` was run once against the same registered target on 13 December 2026 ([evidence](evidence/http-method-abuse-ec2/README.md)).

**What CloudAttackLab itself does with AWS in M3: nothing.** The platform never receives AWS credentials and never calls an AWS API. It talks to ShopCloud over HTTP, through a tunnel that you open in your own WSL shell. The AWS connector, CloudTrail and IAM work are later milestones (M4–M7) and are not part of this guide.

## 1. How it fits together

```
WSL 2 (this machine)                                              AWS sandbox account, one region
──────────────────────────────────────────────                    ──────────────────────────────────────────
backend (host network) ──► 127.0.0.2:8090                          EC2 "cloudattacklab-shopcloud" (Ubuntu 24.04)
                              │  ssh -L 127.0.0.2:8090:127.0.0.1:8090   │  security group: NO inbound rules
                              └─► ssh ──ProxyCommand──► aws ssm ──HTTPS (outbound only)──► SSM ──► sshd
                                                                   │  ShopCloud: docker compose, 127.0.0.1:8090 only
local standalone ShopCloud: 127.0.0.1:8090 (unchanged)             │  IMDSv2 required, hop limit 1
```

- **No inbound port at all.** The security group has no inbound rule, not even for SSH. SSH runs *inside* an AWS Systems Manager (SSM) Session Manager session, which the SSM Agent on the instance opens **outbound** over HTTPS.
- **ShopCloud never listens publicly.** It uses the unchanged `shopcloud/docker-compose.yml`, which publishes `127.0.0.1:8090` on the instance only.
- **No CloudAttackLab configuration change.** The tunnel listens on `127.0.0.2:8090` in WSL, where the backend's host network lives. That address is inside the backend's default target policy (`TARGET_ALLOWED_CIDRS=127.0.0.0/8`, `TARGET_ALLOWED_PORTS=8090`), so `.env` and `docker-compose.yml` stay as they are. The local standalone ShopCloud keeps `127.0.0.1:8090`, and the registered target `shopcloud-demo` keeps its pinned address. A regression test checks this premise (`backend/tests/test_url_policy.py::test_a_remote_shopcloud_is_reached_through_a_loopback_tunnel_with_the_default_policy`).
- **Everything in transit is encrypted.** The lab token and the synthetic test logins travel only inside SSH, inside the SSM channel (TLS).

### Why not something simpler

| Option | Why it was not chosen |
|---|---|
| Open port 8090 to the internet, or widen `TARGET_ALLOWED_CIDRS` to the instance's address | ShopCloud would be publicly reachable over plain HTTP. Not acceptable |
| Plain SSM port forwarding (`AWS-StartPortForwardingSession`) | Its local end always listens on `127.0.0.1`, which the local standalone ShopCloud already uses. It would need another port, so a `TARGET_ALLOWED_PORTS` change in `docker-compose.yml` |
| SSH with port 22 open to your own /32 | Works, but adds an inbound rule that depends on your changing home address |
| A VPN | Far more setup than a lab needs |

## 2. Conventions in this guide

Every command block starts with a line saying **where** it runs and **which AWS profile** it uses:

| Label | Meaning |
|---|---|
| **WSL** | Your WSL 2 Ubuntu shell on this machine |
| **EC2** | A shell on the instance, opened with `ssh cal-ec2` (section 7), or the SSM shell where the step says so |
| **Windows** | PowerShell in the repository, using Windows Git |
| **Dashboard** | CloudAttackLab's dashboard, <http://127.0.0.1:5173> |
| **profile `cal-admin`** | An AWS profile that can create and delete the resources below (your sandbox administrator role) |
| **profile `cal-tunnel`** | A least-privilege profile that can only open sessions to the tagged lab instance (section 4.2) |
| **no AWS** | The command does not use AWS credentials |

Placeholders: `<region>` (your sandbox region, for example `eu-west-1`), `<account-id>`, `<instance-id>`, `<sha>` (the commit you deploy). In one WSL shell you can set these once:

```bash
# WSL · no AWS
export AWS_REGION=<region>
```

**Keep these out of chat, issues, commits and evidence:** AWS account IDs, instance, security-group, subnet and volume IDs, public IP addresses, the output of `aws sts get-caller-identity`, and any value from the instance's `shopcloud/.env`. When you report a result, say what it showed ("PingStatus is Online"), not the raw output.

**Credentials** stay in the standard AWS places in WSL (`~/.aws/config`, and the SSO token cache in `~/.aws/sso/cache`). They are never put in the repository, the platform's `.env` or database, or the instance.

## 3. Cost: running, stopped, terminated

Approximate on-demand prices for us-east-1 at the time of writing; check the EC2 pricing page for your region.

| State | What you pay for | Roughly |
|---|---|---|
| **Running** | t3.small (about $0.021/h) + its public IPv4 address (about $0.005/h) + the 16 GB gp3 volume | about $0.026/h, about $19 per month if left running |
| **Stopped** | Only the volume (about $0.08 per GB-month, so about $1.30 per month). No compute, and the public IPv4 address is released | about $1.30 per month |
| **Terminated** | Nothing, once section 12.3 is done (the volume is deleted with the instance) | $0 |

Other notes:
- No NAT gateway, VPC endpoint, Elastic IP, load balancer or CloudWatch log group is used.
- `CpuCredits=standard` prevents T3 "unlimited" surplus-credit charges.
- Set an AWS Budgets alert on the sandbox account before you start (for example $5).

## 4. One-time preparation

### 4.1 Tools and identity

Install the AWS CLI v2 and the Session Manager plugin **from AWS's own download locations**, following AWS's installation pages:
- AWS CLI v2: `https://awscli.amazonaws.com/awscli-exe-linux-x86_64.zip` (AWS documents an optional PGP signature check);
- Session Manager plugin for Ubuntu: `https://s3.amazonaws.com/session-manager-downloads/plugin/latest/ubuntu_64bit/session-manager-plugin.deb`, installed with `sudo dpkg -i session-manager-plugin.deb`.

```bash
# WSL · no AWS
aws --version
session-manager-plugin --version
```

Configure the two profiles with IAM Identity Center (SSO). Keys in `~/.aws/credentials` also work, but SSO avoids long-lived keys.

```bash
# WSL · profiles cal-admin and cal-tunnel
aws configure sso --profile cal-admin
aws configure sso --profile cal-tunnel
aws sso login --profile cal-admin
aws sts get-caller-identity --profile cal-admin     # check yourself that this is the SANDBOX account; do not paste it
```

If you only have one administrator profile in the sandbox, you can use it wherever this guide says `cal-tunnel`. The least-privilege profile is still the recommended setup, and section 6 checks it.

Create the SSH key. Only its public half ever leaves this machine.

```bash
# WSL · no AWS
ssh-keygen -t ed25519 -f "$HOME/.ssh/cal-ec2" -C cal-ec2     # a passphrase is recommended
chmod 600 "$HOME/.ssh/cal-ec2"
ssh-keygen -lf "$HOME/.ssh/cal-ec2.pub"                       # note this fingerprint for section 6
```

### 4.2 IAM: the instance role, and the session policy for `cal-tunnel`

The instance role gets **only** `AmazonSSMManagedInstanceCore`, which is what the SSM Agent needs to register and carry sessions. It has no other permission.

```bash
# WSL · profile cal-admin
aws iam create-role --profile cal-admin --role-name cal-shopcloud-ec2-role \
  --tags Key=cloudattacklab:lab,Value=true \
  --assume-role-policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"Service":"ec2.amazonaws.com"},"Action":"sts:AssumeRole"}]}'
aws iam attach-role-policy --profile cal-admin --role-name cal-shopcloud-ec2-role \
  --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore
aws iam create-instance-profile --profile cal-admin --instance-profile-name cal-shopcloud-ec2-profile
aws iam add-role-to-instance-profile --profile cal-admin \
  --instance-profile-name cal-shopcloud-ec2-profile --role-name cal-shopcloud-ec2-role
```

The `cal-tunnel` permission set gets this inline policy (IAM Identity Center → Permission sets → `cal-tunnel` → Inline policy; in the console, as `cal-admin`). Replace `<region>` and `<account-id>`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SessionsOnlyToTaggedLabInstances",
      "Effect": "Allow",
      "Action": "ssm:StartSession",
      "Resource": "arn:aws:ec2:<region>:<account-id>:instance/*",
      "Condition": {
        "StringEquals": { "ssm:resourceTag/cloudattacklab:lab": "true" },
        "BoolIfExists": { "ssm:SessionDocumentAccessCheck": "true" }
      }
    },
    {
      "Sid": "OnlyTheSshAndShellDocuments",
      "Effect": "Allow",
      "Action": "ssm:StartSession",
      "Resource": [
        "arn:aws:ssm:<region>::document/AWS-StartSSHSession",
        "arn:aws:ssm:<region>:<account-id>:document/SSM-SessionManagerRunShell"
      ]
    },
    {
      "Sid": "OnlyOwnSessions",
      "Effect": "Allow",
      "Action": ["ssm:TerminateSession", "ssm:ResumeSession"],
      "Resource": "arn:aws:ssm:*:*:session/${aws:userid}-*"
    },
    {
      "Sid": "ReadOnlyStatus",
      "Effect": "Allow",
      "Action": ["ec2:DescribeInstances", "ssm:DescribeInstanceInformation", "ssm:DescribeSessions", "ssm:GetConnectionStatus"],
      "Resource": "*"
    }
  ]
}
```

If ending a session is denied for an SSO user, the session ID prefix is not `${aws:userid}`. Look at the `SessionId` that `aws ssm describe-sessions --state Active --profile cal-tunnel` shows for your own session, and change only that `Resource`.

### 4.3 The security group: no inbound rules, and only two outbound rules

ShopCloud's instance needs outbound HTTPS (SSM, Docker Hub, the Python image) and HTTP (the Ubuntu archive). Nothing else, and nothing inbound. DNS through the VPC resolver and the Amazon Time Sync Service (`169.254.169.123`) are not filtered by security groups, so they need no rule.

A new security group comes with an "all traffic to `0.0.0.0/0`" outbound rule, and, **if the VPC has an IPv6 CIDR block, also an "all traffic to `::/0`" outbound rule**. The steps below list every rule first, remove every outbound rule, IPv4 and IPv6, and then add back only the two IPv4 rules.

```bash
# WSL · profile cal-admin
VPC=$(aws ec2 describe-vpcs --profile cal-admin --filters Name=is-default,Values=true --query 'Vpcs[0].VpcId' --output text)
SG=$(aws ec2 create-security-group --profile cal-admin --group-name cal-shopcloud-sg \
  --description "CloudAttackLab ShopCloud: no inbound" --vpc-id "$VPC" \
  --tag-specifications 'ResourceType=security-group,Tags=[{Key=cloudattacklab:lab,Value=true}]' \
  --query GroupId --output text)

# 1. Inspect every rule, IPv4 and IPv6 (v6 shows "::/0" when the VPC added an IPv6 rule).
aws ec2 describe-security-group-rules --profile cal-admin --filters Name=group-id,Values="$SG" \
  --query 'SecurityGroupRules[].{egress:IsEgress,proto:IpProtocol,from:FromPort,to:ToPort,v4:CidrIpv4,v6:CidrIpv6,prefixList:PrefixListId,group:ReferencedGroupInfo.GroupId}' \
  --output table

# 2. Remove every outbound rule (the IPv4 and, if present, the IPv6 "allow all").
for RULE in $(aws ec2 describe-security-group-rules --profile cal-admin --filters Name=group-id,Values="$SG" \
                --query 'SecurityGroupRules[?IsEgress].SecurityGroupRuleId' --output text); do
  aws ec2 revoke-security-group-egress --profile cal-admin --group-id "$SG" --security-group-rule-ids "$RULE"
done

# 3. Allow only HTTPS and HTTP out, IPv4 only.
aws ec2 authorize-security-group-egress --profile cal-admin --group-id "$SG" --ip-permissions \
  '[{"IpProtocol":"tcp","FromPort":443,"ToPort":443,"IpRanges":[{"CidrIp":"0.0.0.0/0","Description":"SSM, Docker Hub, image pulls"}]},
    {"IpProtocol":"tcp","FromPort":80,"ToPort":80,"IpRanges":[{"CidrIp":"0.0.0.0/0","Description":"Ubuntu archive"}]}]'

# 4. Check again.
aws ec2 describe-security-group-rules --profile cal-admin --filters Name=group-id,Values="$SG" \
  --query 'SecurityGroupRules[].{egress:IsEgress,proto:IpProtocol,from:FromPort,to:ToPort,v4:CidrIpv4,v6:CidrIpv6,prefixList:PrefixListId,group:ReferencedGroupInfo.GroupId}' \
  --output table
```

**Expected after step 4: exactly two rows.** Both have `egress` True and `v4` `0.0.0.0/0`; one is tcp 443–443, the other tcp 80–80. In both, `v6`, `prefixList` and `group` are `None`. There is **no** row with `egress` False (no inbound rule) and **no** row with a `v6` value (no IPv6 egress). If anything else appears, revoke it by its rule ID before you continue.

The instance should not get an IPv6 address either. In the default VPC this is the default; check it:

```bash
# WSL · profile cal-admin
SUBNET=$(aws ec2 describe-subnets --profile cal-admin --filters Name=vpc-id,Values="$VPC" Name=default-for-az,Values=true \
  --query 'Subnets[0].SubnetId' --output text)
aws ec2 describe-subnets --profile cal-admin --subnet-ids "$SUBNET" \
  --query 'Subnets[0].{autoIpv6:AssignIpv6AddressOnCreation,autoPublicIpv4:MapPublicIpOnLaunch,ipv6Blocks:Ipv6CidrBlockAssociationSet}'
```

Expected: `autoIpv6` false, `autoPublicIpv4` true (outbound access without a NAT gateway; nothing can connect in, because the security group has no inbound rule), `ipv6Blocks` empty.

## 5. Launch the instance

```bash
# WSL · profile cal-admin
aws ec2 import-key-pair --profile cal-admin --key-name cal-ec2 \
  --public-key-material "fileb://$HOME/.ssh/cal-ec2.pub" \
  --tag-specifications 'ResourceType=key-pair,Tags=[{Key=cloudattacklab:lab,Value=true}]'

AMI=$(aws ssm get-parameters --profile cal-admin \
  --names /aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id \
  --query 'Parameters[0].Value' --output text)       # Canonical's current Ubuntu 24.04 LTS image

aws ec2 run-instances --profile cal-admin \
  --image-id "$AMI" --instance-type t3.small --key-name cal-ec2 \
  --subnet-id "$SUBNET" --security-group-ids "$SG" \
  --iam-instance-profile Name=cal-shopcloud-ec2-profile \
  --metadata-options HttpTokens=required,HttpPutResponseHopLimit=1,HttpEndpoint=enabled \
  --block-device-mappings 'DeviceName=/dev/sda1,Ebs={VolumeSize=16,VolumeType=gp3,Encrypted=true,DeleteOnTermination=true}' \
  --credit-specification CpuCredits=standard \
  --tag-specifications \
    'ResourceType=instance,Tags=[{Key=Name,Value=cloudattacklab-shopcloud},{Key=cloudattacklab:lab,Value=true}]' \
    'ResourceType=volume,Tags=[{Key=cloudattacklab:lab,Value=true}]' \
  --query 'Instances[0].InstanceId' --output text
```

Use `fileb://$HOME/...`, not `fileb://~/...`: inside the `fileb://` argument the shell does not expand `~`.

| Setting | Why |
|---|---|
| Ubuntu 24.04 LTS | `docker.io` and `docker-compose-v2` are in its archive, and the SSM Agent is preinstalled (as a snap) |
| t3.small | Builds the image in a reasonable time. t3.micro works but is slow |
| `HttpTokens=required`, hop limit 1 | IMDSv2 only; containers on the Docker bridge cannot reach the instance metadata service |
| Encrypted gp3, `DeleteOnTermination=true` | Encryption at rest, and no orphaned volume after termination |
| Tag `cloudattacklab:lab=true` | The `cal-tunnel` policy only allows sessions to tagged instances, and teardown finds leftovers by this tag |

Keep the instance ID in your shell (`INSTANCE=<instance-id>`); do not write it into the repository.

## 6. Verify the prerequisites before anything else

Wait two or three minutes after launch for the SSM Agent to register. Use `aws sso login --profile cal-tunnel` first.

| # | Check | Where · profile | Command | Expected |
|---|---|---|---|---|
| 1 | The SSM Agent is registered and online | WSL · `cal-tunnel` | `aws ssm describe-instance-information --profile cal-tunnel --filters Key=InstanceIds,Values=$INSTANCE --query 'InstanceInformationList[0].{ping:PingStatus,platform:PlatformName,agent:AgentVersion}'` | `ping` `Online`, platform Ubuntu |
| 2 | The instance role, IMDS settings and security group are as launched | WSL · `cal-admin` | `aws ec2 describe-instances --profile cal-admin --instance-ids $INSTANCE --query 'Reservations[0].Instances[0].{profile:IamInstanceProfile.Arn,tokens:MetadataOptions.HttpTokens,hops:MetadataOptions.HttpPutResponseHopLimit,groups:SecurityGroups[].GroupName,ipv6:NetworkInterfaces[0].Ipv6Addresses}'` | profile ends in `cal-shopcloud-ec2-profile`; `tokens` `required`; `hops` 1; `groups` `["cal-shopcloud-sg"]`; `ipv6` empty |
| 3 | `cal-tunnel` may open a shell session (IAM) | WSL · `cal-tunnel` | `aws ssm start-session --profile cal-tunnel --target $INSTANCE` | A shell as `ssm-user`. Keep it open for checks 4–6 |
| 4 | The SSM Agent runs on the instance | EC2 (the SSM shell) · no AWS | `sudo snap services amazon-ssm-agent` | `enabled  active` |
| 5 | `sshd` is running | EC2 (the SSM shell) · no AWS | `systemctl is-active ssh.socket ssh.service` | At least one `active` (Ubuntu 24.04 starts sshd on demand through `ssh.socket`) |
| 6 | The imported key belongs to user `ubuntu` | EC2 (the SSM shell) · no AWS | `sudo ssh-keygen -lf /home/ubuntu/.ssh/authorized_keys` | The same fingerprint as `ssh-keygen -lf "$HOME/.ssh/cal-ec2.pub"` in WSL (section 4.1) |
| 7 | Note the host key, for the first SSH login | EC2 (the SSM shell) · no AWS | `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub` | A fingerprint. Then `exit` the SSM shell |
| 8 | SSH over SSM works (IAM permission for `AWS-StartSSHSession`) | WSL · `cal-tunnel` | `ssh cal-ec2 true` (needs the SSH configuration below) | On the first connection SSH shows the host key fingerprint: compare it with check 7 and accept only if it matches. Exit code 0 |
| 9 | Optional: `cal-tunnel` cannot reach an untagged instance | WSL · `cal-tunnel` | `aws ssm start-session --profile cal-tunnel --target <an-untagged-instance-id>` | `AccessDeniedException` |

SSH configuration for check 8 (WSL, `~/.ssh/config`; `chmod 600 ~/.ssh/config`). It uses the `cal-tunnel` profile:

```
# WSL · ~/.ssh/config · profile cal-tunnel
Host cal-ec2
  HostName <instance-id>
  User ubuntu
  IdentityFile ~/.ssh/cal-ec2
  IdentitiesOnly yes
  ProxyCommand sh -c "aws ssm start-session --profile cal-tunnel --region <region> --target %h --document-name AWS-StartSSHSession --parameters portNumber=%p"
  ServerAliveInterval 30
  ServerAliveCountMax 3
  ExitOnForwardFailure yes
```

Stop here if any check fails. Section 13 lists the usual causes.

## 7. Harden the instance and install Docker

```bash
# EC2 (ssh cal-ec2) · no AWS
sudo apt-get update && sudo apt-get -y upgrade
sudo apt-get -y install docker.io docker-compose-v2
echo '{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"}}' | sudo tee /etc/docker/daemon.json
sudo systemctl restart docker
[ -f /var/run/reboot-required ] && sudo reboot      # reconnect with ssh cal-ec2 afterwards
```

The `ubuntu` user is deliberately **not** added to the `docker` group: membership of that group is equivalent to root. Every Docker command on the instance therefore uses `sudo`. Then check:

```bash
# EC2 (ssh cal-ec2) · no AWS
systemctl is-enabled unattended-upgrades          # enabled (security updates install automatically)
sudo sshd -T | grep -Ei '^(passwordauthentication|kbdinteractiveauthentication|permitrootlogin)'
                                                  # passwordauthentication no, kbdinteractiveauthentication no,
                                                  # permitrootlogin without-password (or no)
timedatectl | grep -i synchronized                # System clock synchronized: yes
sudo docker compose version                       # Docker Compose version v2...
```

The clock matters: CloudAttackLab and ShopCloud refuse signed integration requests more than 60 seconds apart. Ubuntu's time service and the Amazon Time Sync Service keep it correct.

## 8. Deploy ShopCloud

Deploy a **committed** version of `shopcloud/` and record which one. The ShopCloud code with the M1 account endpoints is on a local branch that has not been pushed, so cloning from GitHub would get an older ShopCloud without `account_control`.

```powershell
# Windows (repository) · no AWS
git rev-parse HEAD                                   # this is <sha>
git -c core.autocrlf=false archive --format=tar.gz -o "$env:TEMP\shopcloud-<sha>.tar.gz" <sha> shopcloud
```

`core.autocrlf=false` keeps Windows line endings out of the archive.

```bash
# WSL · profile cal-tunnel (through ~/.ssh/config)
scp "/mnt/c/Users/<you>/AppData/Local/Temp/shopcloud-<sha>.tar.gz" cal-ec2:~
```

```bash
# EC2 (ssh cal-ec2) · no AWS
umask 077
mkdir -p ~/shopcloud-deploy
tar -xzf ~/shopcloud-<sha>.tar.gz -C ~/shopcloud-deploy --strip-components=1   # the archive's shopcloud/ folder becomes ~/shopcloud-deploy
echo "<sha>" > ~/shopcloud-deploy/DEPLOYED_COMMIT
cd ~/shopcloud-deploy
python3 -c "import secrets; print('LAB_CONTROL_TOKEN=' + secrets.token_urlsafe(32)); print('INTEGRATION_KEY=' + secrets.token_urlsafe(32)); print('INTEGRATION_INSTANCE_ID=shopcloud-ec2')" > .env
ls -l .env                                           # -rw------- ubuntu ubuntu
sudo docker compose up -d --build                    # reads docker-compose.yml and .env in this folder
sudo docker compose ps                               # shopcloud-standalone ... (healthy)
```

ShopCloud lives in `~/shopcloud-deploy/` on the instance: `docker-compose.yml`, `Dockerfile`, `shop/` and `.env` are directly in it. Every later command on the instance runs from there. The two secrets are created on the instance and stay there; the dashboard is the only other place they go (section 10). Then check:

```bash
# EC2 (ssh cal-ec2) · no AWS
curl -s 127.0.0.1:8090/health; echo                                            # {"status":"ok"}
curl -s -o /dev/null -w '%{http_code}\n' 127.0.0.1:8090/lab/accounts/lab_user  # 403: the M1 account endpoints exist
sudo ss -ltnp                          # 127.0.0.1:8090 (docker-proxy) for ShopCloud; nothing else on 8090;
                                       # sshd on port 22 (unreachable: no inbound rule); systemd-resolved on 127.0.0.53
sudo docker compose exec shopcloud-standalone python -c "import urllib.request as u; u.urlopen(u.Request('http://169.254.169.254/latest/api/token', method='PUT', headers={'X-aws-ec2-metadata-token-ttl-seconds': '60'}), timeout=3)"
                                       # must FAIL (timeout): with hop limit 1 a container cannot reach instance metadata
```

## 9. Open the tunnel, and practise recovering it

Keep the WSL keep-alive running (`Start-Process -WindowStyle Hidden wsl -ArgumentList '-d','Ubuntu','--','sleep','14400'` in PowerShell): WSL stops every container, and every tunnel, when it goes idle.

```bash
# WSL, its own terminal (leave it open) · profile cal-tunnel
aws sso login --profile cal-tunnel        # when the SSO session has expired
ssh -N -L 127.0.0.2:8090:127.0.0.1:8090 cal-ec2
```

```bash
# WSL, another terminal · no AWS
curl -s http://127.0.0.2:8090/health; echo                                            # {"status":"ok"}
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.2:8090/lab/accounts/lab_user  # 403
docker exec cloudattacklab-backend-1 python -c "import urllib.request; print(urllib.request.urlopen('http://127.0.0.2:8090/health', timeout=5).read())"
                                                                                      # b'{"status":"ok"}': the backend reaches it too
```

**Recovery drill (do it once before any demonstration):**
1. Stop the `ssh -N` process (Ctrl+C). `curl -s --max-time 5 http://127.0.0.2:8090/health` must now fail.
2. Start it again with the same command. `/health` answers again.
3. If this happens during a demonstration, CloudAttackLab marks the target's lab `error` (`handshake_failed`) or its health `unreachable`. After restarting the tunnel, an admin clicks **Verify connection** in Target Management (and **Verify telemetry** if asked). Expired SSO session? Run `aws sso login --profile cal-tunnel` first.

**Optional outside check:** from a different network (for example a phone hotspot), `curl --max-time 5 http://<public-ip>:8090` and `nc -vz -w 5 <public-ip> 22` must both time out. Report "timed out", not the address.

## 10. Register and authorize the target

| # | Where | Who | Step |
|---|---|---|---|
| 1 | WSL (your terminal only) · `cal-tunnel` | you | `ssh cal-ec2 'grep -E "^(LAB_CONTROL_TOKEN\|INTEGRATION_KEY)=" ~/shopcloud-deploy/.env'` to read the two secrets. Do not paste them anywhere but the form |
| 2 | Dashboard → Target Management → Register target | admin | Name `shopcloud-ec2`; connection method **Application integration**; URL `http://127.0.0.2:8090`; asset criticality **medium**; the integration key and lab control token from step 1 |
| 3 | Dashboard | admin | **Verify connection.** Expect instance `shopcloud-ec2`, the ShopCloud version, and five features including `account_control` |
| 4 | Dashboard | admin | **Verify telemetry** |
| 5 | Dashboard, **right before the demonstrations** | admin | **Authorize**: both `authentication_abuse` and `unauthorized_resource_access`, valid for **60 minutes**, **3 runs** (two plus one spare) |

Why criticality `medium`: demonstrations 1 and 2 ran on the bundled lab, which the risk model scores as `bundled_lab: medium` (+0 points, `backend/app/risk/risk_model.yaml`). The existing registered target `shopcloud-demo` is also `medium`. With the same value, the EC2 scores can be compared directly with the local ones (60 and 46 for the same event counts).

Registering the target creates the lab `shopcloud-ec2 (external)`. A registered target cannot be deleted or renamed later, so register it only once.

## 11. Run the demonstrations, then close down in this order

The runbook is [docs/demos/ec2-shopcloud.md](demos/ec2-shopcloud.md). The order matters, because **the response engine refuses approve, reverify and rollback without an active authorization** (`backend/app/response/engine.py`, `_external_client`):

1. Run D1 and then D2 with `tools/run_local_demo.py`, while the authorization is active. The tool refuses to start with less than 30 minutes left. For each demonstration it approves the response (a second user), verifies it, **verifies it again**, undoes it (D1 by run cleanup, D2 by an explicit rollback, then cleanup), and checks that no response is left applied on the lab.
2. Confirm the reverted state on the instance (section 11.1).
3. **Only then** revoke the authorization (Dashboard → Target Management → **Revoke**, operator).
4. **Then** stop the tunnel (Ctrl+C on `ssh -N`).
5. Check the evidence (section 11.2).
6. Then pause or tear down AWS (section 12).

If the authorization ends while a response is still applied (for example after an interruption), do not revoke or stop anything: an admin authorizes again, and the rollback or cleanup is finished first.

### 11.1 Confirm the baseline on the instance

The lab token stays on the instance:

```bash
# EC2 (ssh cal-ec2) · no AWS
cd ~/shopcloud-deploy
T=$(grep '^LAB_CONTROL_TOKEN=' .env | cut -d= -f2-)
for p in rate-limit accounts/lab_user accounts/lab_restricted; do
  curl -s -H "X-Lab-Token: $T" "127.0.0.1:8090/lab/$p"; echo
done
unset T
```

Expected: the rate limit has `"enabled": false`; both accounts have `"disabled": false`.

Also note one `request_id` from the D1 evidence and find it in ShopCloud's own log on the instance: `cd ~/shopcloud-deploy && sudo docker compose logs shopcloud-standalone | grep -c <request_id>` (a count of 1 or more means found). Report "found", not the line.

### 11.2 Check the evidence before anything is committed

Run this in WSL from the repository root (`/mnt/d/.../cloudattacklab-week1`). Only the `ssh` step uses AWS (profile `cal-tunnel`, through `~/.ssh/config`). Nothing here prints a secret value.

```bash
# WSL (repository root) · profile cal-tunnel for the ssh step only
FILES=(evidence/m3/*.json docs/demos/ec2-shopcloud.md docs/demos/README.md docs/aws-ec2-shopcloud.md README.md)

# 1. Pattern scan: identifiers, ARNs, public IPs, tokens, random-looking strings
python3 tools/check_evidence.py "${FILES[@]}"

# 2. Known-secret scan: the actual secret values, collected in a private temporary file
umask 077; S=$(mktemp)
ssh cal-ec2 'grep -E "^(LAB_CONTROL_TOKEN|INTEGRATION_KEY)=" ~/shopcloud-deploy/.env' | sed 's/^/EC2_/' > "$S"
[ "$(grep -c . "$S")" -eq 2 ] && echo "EC2 secrets read" || echo "EC2 secrets NOT read: the known-secret scan is INCOMPLETE"
KEEP='^(POSTGRES_PASSWORD|LAB_CONTROL_TOKEN|GF_SECURITY_ADMIN_PASSWORD|CAL_ADMIN_PASSWORD|CAL_SECRET_KEY|INTEGRATION_KEY|DEMO_OPERATOR_PASSWORD|DEMO_APPROVER_PASSWORD)='
grep -E "$KEEP" .env                   2>/dev/null | sed 's/^/LOCAL_ROOT_/' >> "$S"
grep -E "$KEEP" shopcloud/.env         2>/dev/null | sed 's/^/LOCAL_SHOP_/' >> "$S"
grep -E "$KEEP" ~/cal-demo-credentials 2>/dev/null | sed 's/^/DEMO_/'       >> "$S"
sed 's/=.*//' "$S"                     # the names that will be checked, never the values
python3 tools/check_evidence.py --secrets-stdin "${FILES[@]}" < "$S"
rm -f "$S"; unset S KEEP
```

How to read the result:
- **The EC2 line must say `EC2 secrets read`.** If the SSH connection fails, the scan still runs on the local secrets and can still say `nothing found`, so that result covers only the local secrets. Open the tunnel profile's session (`aws sso login --profile cal-tunnel`) and run it again.
- **Only secrets are fed in**, filtered by name. `INTEGRATION_INSTANCE_ID` is left out on purpose. It is an identifier, and its value appears in the evidence as the target and lab name, so it would be reported as a leaked secret.
- **Every value gets a prefix naming its source** (`EC2_`, `LOCAL_ROOT_`, …). The scanner keeps one value per name, so without the prefix a `LAB_CONTROL_TOKEN` read later would silently replace an earlier one, and that one would not be checked.
- The second scan reports a match by the setting's name only. It never prints the value.
- **Findings still need a person to read them.** The pattern scan reports account IDs, ARNs, EC2 resource IDs and host names, access-key IDs, public IP addresses, bearer tokens, sensitive JSON fields and random-looking strings. Some are expected: this guide's ARN templates with `<region>`/`<account-id>`, the AWS-managed policy ARN, and the secret-generation command in section 8 are reported but are not leaks. Check every finding at the file and line it gives. Equally, `nothing found` is a safety net, not a proof: read every file as well before committing it.

## 12. Pause or tear down

### 12.1 `docker compose down -v` is for the disposable EC2 lab only

Running `docker compose down -v` deletes the Compose project's volumes. **Never run it in WSL.** There, the project `shopcloud` is your local standalone ShopCloud, and its volume `shopcloud_shop-data` holds its data. On the EC2 instance it is not needed either: terminating the instance deletes its whole disk. To stop ShopCloud on the instance and keep its data, use plain `down`.

### 12.2 Pause (stop)

```bash
# EC2 (ssh cal-ec2) · no AWS
cd ~/shopcloud-deploy && sudo docker compose down     # no -v
```

```bash
# WSL · profile cal-admin
aws ec2 stop-instances --profile cal-admin --instance-ids "$INSTANCE"
```

A stopped instance costs only its volume (section 3). Its public IPv4 address changes when it starts again, which does not matter: the tunnel addresses the instance ID. After a restart, start ShopCloud (`cd ~/shopcloud-deploy && sudo docker compose up -d`), the tunnel, then **Verify connection**.

### 12.3 Remove everything (terminate)

```bash
# WSL · profile cal-admin
aws ec2 terminate-instances --profile cal-admin --instance-ids "$INSTANCE"
aws ec2 wait instance-terminated --profile cal-admin --instance-ids "$INSTANCE"
aws ec2 describe-volumes --profile cal-admin --filters Name=tag:cloudattacklab:lab,Values=true --query 'Volumes[].State'
                                                     # [] (deleted with the instance)
aws ec2 delete-security-group --profile cal-admin --group-id "$SG"
aws ec2 delete-key-pair --profile cal-admin --key-name cal-ec2
aws iam remove-role-from-instance-profile --profile cal-admin \
  --instance-profile-name cal-shopcloud-ec2-profile --role-name cal-shopcloud-ec2-role
aws iam delete-instance-profile --profile cal-admin --instance-profile-name cal-shopcloud-ec2-profile
aws iam detach-role-policy --profile cal-admin --role-name cal-shopcloud-ec2-role \
  --policy-arn arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore
aws iam delete-role --profile cal-admin --role-name cal-shopcloud-ec2-role
```

Then:
- remove the inline policy from the `cal-tunnel` permission set (IAM Identity Center console, as `cal-admin`);
- search for leftovers: Resource Groups → Tag Editor, all resource types, tag `cloudattacklab:lab` = `true`. Expect none;
- check Billing a day later;
- optionally, in WSL: delete `~/.ssh/cal-ec2` and `~/.ssh/cal-ec2.pub`, the `Host cal-ec2` block in `~/.ssh/config`, and the `cal-ec2` host key line in `~/.ssh/known_hosts`.

**In CloudAttackLab** nothing needs deleting: the authorization is revoked, the target `shopcloud-ec2` stays registered and shows `error` or `unreachable` once the tunnel is gone. That is harmless, and its runs, incidents and responses stay as a record.

## 13. Troubleshooting

| Symptom | Likely cause | What to do |
|---|---|---|
| `describe-instance-information` returns nothing, or `ConnectionLost` | The agent cannot reach SSM: no instance profile, no outbound 443, or no public IPv4 address in a subnet without a NAT gateway | Section 6 check 2; section 4.3; the subnet's `MapPublicIpOnLaunch` |
| `An error occurred (AccessDeniedException) when calling the StartSession operation` | The `cal-tunnel` policy: tag missing on the instance, wrong region or account in an ARN, or the document not listed | Check the instance tag and section 4.2 |
| `ssh cal-ec2` asks for a password, or says `Permission denied (publickey)` | Wrong key, or the key pair was not chosen at launch | Section 6 check 6 |
| `Host key verification failed` after re-creating the instance | A new instance has a new host key | Remove the old `cal-ec2` line from `~/.ssh/known_hosts`, then compare the new fingerprint (section 6 check 7) |
| `ssh: ... bind [127.0.0.2]:8090: Address already in use` | An old tunnel is still running | `pkill -f '127.0.0.2:8090'`, then start it again |
| The target's lab is `error`, or a run is refused `handshake_failed` | The tunnel is down, or the instance or ShopCloud stopped | Section 9 recovery; then **Verify connection** |
| Handshake or telemetry refused with `unauthorized` | Clock skew over 60 s, or the wrong key pasted | `timedatectl` on the instance; register a new target name with the right secrets if they were wrong |
| `capability_missing` for `suspend_test_account` | The deployed ShopCloud predates M1 | Check `/lab/accounts/lab_user` answers 403 (section 8), redeploy, then **Verify connection** |
| A run or approval is refused `not_authorized` | The authorization expired or its runs are used up | An admin authorizes again (section 10, step 5) |
| `sudo docker compose up --build` fails to pull | No outbound 443 | Section 4.3 |
