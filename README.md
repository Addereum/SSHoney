# 🐝 Bag of Honey

**Bag of Honey** is a lightweight, modern multi-protocol honeypot written in Java. It natively simulates **SSH**, **Telnet**, **TCP**, and **UDP** services to log connection attempts, malicious payloads, and brute-force credentials directly into a robust PostgreSQL database.

## 🌟 Features
- **Realistic SSH & Telnet Interactive Shell**: Mimics an Ubuntu environment, engaging automated brute-force scripts with fake standard responses for common enumeration commands (`whoami`, `id`, `pwd`, etc.) to trap attackers significantly longer.
- **Malware Capture**: Automatically intercepts `wget` and `curl` commands executed by attackers in the fake shells, safely downloading the malware payloads and storing them as binary blobs in the database.
- **GeoIP & ASN Enrichment**: Automatically resolves attacker IPs to their Country, City, and ISP/Provider using MaxMind's GeoLite2 databases.
- **Discord / Telegram Webhooks**: Receive batched real-time alerts when attackers successfully brute-force your honeypot or trigger malware downloads.
- **TCP & UDP Noise Collection**: Generic listeners efficiently logging payloads, timing, and IP metadata.
- **Docker First**: Instantly deploy via `docker-compose` along with a pre-configured database.
- **Adminer Web Panel**: Easily browse, analyze, and export your attacker-logs via the built-in `http://localhost:8080` graphical interface!

---

## 🚀 Quick Start (Docker)

Running Bag of Honey is designed to be completely headache-free.

```bash
# Clone the repository
git clone https://github.com/Addereum/SSHoney.git
cd SSHoney

# Build & spin up the honeypot, the database, and the web panel
docker-compose up -d --build
```

### 🌍 Enabling GeoIP & ASN (Optional but Recommended)
Due to licensing restrictions, the MaxMind GeoIP databases cannot be bundled with the project. To enable GeoIP lookup (Country, City, ISP):
1. Create a free account at [MaxMind](https://www.maxmind.com/en/geolite2/signup).
2. Download the **GeoLite2 City** and **GeoLite2 ASN** databases (`.mmdb` format).
3. Place both files directly into the `data/` folder of this project:
   - `data/GeoLite2-City.mmdb`
   - `data/GeoLite2-ASN.mmdb`
4. Restart your Docker container. If the files are present, IP lookups will work automatically. If they are missing, the GeoIP database columns will simply remain empty.

### 🔔 Enabling Webhooks
You can receive push notifications to your Discord or Telegram.
1. Open the `docker-compose.yml` file.
2. Under the `environment` section, set `HONEY_WEBHOOK_ENABLE: "true"`.
3. Set your webhook URL in `HONEY_WEBHOOK_URL`.
Alerts are batched and sent every 3 minutes to prevent spam and rate-limits.

---

### Accessing the Web Panel (Attacker Logs)
Once the containers are running, you can visually inspect all attacker logs without having to fumble with the command line!
1. Open your browser and navigate to **[http://localhost:8080](http://localhost:8080)**
2. Log in using the default secure Docker setup:
   - **System:** `PostgreSQL`
   - **Server:** `db`
   - **Username:** `honey`
   - **Password:** `honey`
   - **Database:** `honey`
3. Click on the `auth_attempts`, `ssh_commands`, or `malware_downloads` tables, hit "Select Data", and monitor your traps in real-time!

---

## 🛠 Architecture & Ports

The application opens and listens to the following fake services by default:
- **`2222`** -> Fake SSH Server (traps auth credentials & interactive shell commands)
- **`2323`** -> Fake Telnet Server (simulates legacy IoT brute-force targets)
- **`4000`** -> Fake UDP honeypot
- **`5000`** -> Fake TCP honeypot

*Security Notice: The underlying PostgreSQL database and the Adminer web panel are **only bound to `localhost` (127.0.0.1)** to safely prevent the public internet from accessing your backend infrastructure!*

---

## 🏗 Source Build (Manual)

If you wish to compile or edit the Java project locally:

1. Ensure **Java 21+** and **Maven 3+** are installed.
2. Run the Maven build command:
   ```bash
   mvn clean package -DskipTests
   ```
3. The standalone JAR will be located at `target/bagofhoney-1.0-SNAPSHOT-shaded.jar`.

## ⚖️ Legal Notice
Use this software **only in controlled environments** you own. Running a honeypot exposed to the public internet may collect sensitive data and could be subject to local privacy laws.

## 📝 License
MIT License - © Addereum
