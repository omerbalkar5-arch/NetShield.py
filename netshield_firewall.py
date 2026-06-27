import asyncio
import logging
import time
from typing import Set, Dict

# Kurumsal SOC (Security Operations Center) log formatı
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s [%(levelname)s] (NetShield Core) %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S'
)

class NetShieldFirewall:
    """
    Enterprise-grade Asynchronous Network Firewall and Connection Filter.
    Tehdit istihbaratı tabanlı IP engelleme ve dinamik DoS koruma motoru.
    """
    def __init__(self, host: str = "127.0.0.1", port: int = 8085):
        self.host = host
        self.port = port
        self.is_active = False
        
        # 1. Statik Tehdit İstihbaratı Listesi (O(1) arama hızı için Set)
        self.ip_blacklist: Set[str] = {
            "185.220.101.5",  # Bilinen şüpheli TOR çıkış düğümü
            "45.227.254.12",  # Brute-force saldırgan IP simülasyonu
            "198.51.100.42"   # C2 (Komuta Kontrol) sunucu simülasyonu
        }
        
        # 2. Dinamik DoS Koruma Yapısı (Rate Limiting)
        # Hangi IP'nin son 5 saniyede kaç istek attığını ve ne zaman attığını tutar
        self.connection_history: Dict[str, list] = {}
        self.MAX_REQUESTS_PER_WINDOW = 5  # 5 saniyede maksimum istek sınırı
        self.TIME_WINDOW = 5.0             # Takip penceresi (saniye)
        
        logging.info("[BAŞLANGIÇ] NetShield Firewall Motoru Hazırlanıyor...")

    async def _update_threat_intelligence(self):
        """
        [YENİ ÖZELLİK] Tehdit İstihbaratı Güncelleyici
        Arka planda çalışarak her 60 saniyede bir global blacklist verilerini günceller.
        """
        while self.is_active:
            try:
                logging.info("🔄 [THREAT INTEL] Küresel tehdit istihbaratı listeleri asenkron senkronize ediliyor...")
                # TODO: Gerçek projelerde buraya bir TI API'sine (örn: AbuseIPDB) istek atan kod yazılır.
                # Simülasyon için listeye yeni bir şüpheli IP ekleyelim:
                await asyncio.sleep(2)
                self.ip_blacklist.add("109.201.154.33")
                logging.info(f"✅ [THREAT INTEL] Güncelleme tamamlandı. Bellekteki aktif zararlı IP sayısı: {len(self.ip_blacklist)}")
                
                # 60 saniye boyunca arka planı bloke etmeden uyu
                await asyncio.sleep(60)
            except asyncio.CancelledError:
                break
            except Exception as e:
                logging.error(f"Tehdit istihbaratı güncellenirken hata: {e}")

    async def _check_rate_limit(self, client_ip: str) -> bool:
        """
        [YENİ ÖZELLİK] Dinamik DoS ve Port Taraması Engelleme Motoru
        Aynı IP adresinden çok hızlı istek gelirse IP'yi kalıcı olarak kara listeye alır.
        """
        current_time = time.time()
        
        if client_ip not in self.connection_history:
            self.connection_history[client_ip] = []
            
        # Belirlenen zaman penceresinden (5 saniye) eski olan istek zamanlarını temizle
        self.connection_history[client_ip] = [
            t for t in self.connection_history[client_ip] if current_time - t < self.TIME_WINDOW
        ]
        
        # Yeni isteği geçmişe ekle
        self.connection_history[client_ip].append(current_time)
        
        # Eğer istek sayısı sınırı aştıysa DoS saldırısı olarak değerlendir
        if len(self.connection_history[client_ip]) > self.MAX_REQUESTS_PER_WINDOW:
            logging.critical(f"🚨 [DİNAMİK ENGELLEME] DoS/Port Taraması Tespiti! {client_ip} çok hızlı istek atıyor ({len(self.connection_history[client_ip])} istek/{self.TIME_WINDOW}s). IP KALICI OLARAK ENGELLENDİ!")
            self.ip_blacklist.add(client_ip)  # IP'yi canlı olarak kara listeye fırlat
            return False
            
        return True

    async def _inspect_packet(self, client_ip: str) -> bool:
        """Derin Paket ve IP İnceleme Mekanizması."""
        # 1. Aşama: Kara Liste Kontrolü
        if client_ip in self.ip_blacklist:
            logging.critical(f"🛑 [TEHDİT ENGELLENDİ] Blacklist'te bulunan IP tespit edildi: {client_ip} -> Bağlantı DROP edildi!")
            return False
            
        # 2. Aşama: Hız Limit (Rate Limit) Kontrolü
        is_rate_ok = await self._check_rate_limit(client_ip)
        if not is_rate_ok:
            return False
            
        return True

    async def handle_connection(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter):
        """Her gelen ağ bağlantısını asenkron ve non-blocking olarak karşılayan ana metot."""
        client_address = writer.get_extra_info('peername')
        if not client_address:
            writer.close()
            return
            
        client_ip, client_port = client_address[0], client_address[1]
        logging.info(f"🔄 [YENİ BAĞLANTI] {client_ip}:{client_port} üzerinden gelen istek analiz ediliyor...")

        # Paket süzgecini çalıştır
        is_safe = await self._inspect_packet(client_ip)

        if not is_safe:
            # Güvenli olmayan bağlantıyı yüzüne kapat (TCP RESET / DROP)
            writer.close()
            await writer.wait_closed()
            return

        try:
            # Bağlantı güvenliyse HTTP 200 yanıtı dön
            writer.write(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n[NETSHIELD] Connection Secure. Gateway Passed.\n")
            await writer.drain()
            logging.info(f"✅ [GEÇİŞ İZNLİ] {client_ip} tüm kuralları başarıyla geçti.")
        except Exception as e:
            logging.error(f"Bağlantı işlenirken hata: {e}")
        finally:
            writer.close()
            await writer.wait_closed()

    async def run_firewall(self):
        """Asenkron soket sunucusunu ve arka plan görevlerini ayağa kaldırır."""
        self.is_active = True
        
        # Tehdit istihbaratı güncelleyicisini arka plan görevi (Task) olarak başlat
        intel_task = asyncio.create_task(self._update_threat_intelligence())
        
        server = await asyncio.start_server(self.handle_connection, self.host, self.port)
        logging.info(f"🚀 NetShield Güvenlik Duvarı AKTİF. {self.host}:{self.port} dinleniyor...")
        
        async with server:
            try:
                await server.serve_forever()
            finally:
                # Sunucu kapanırsa arka plan görevini de iptal et
                intel_task.cancel()
                await asyncio.gather(intel_task, return_exceptions=True)

if __name__ == "__main__":
    print("=" * 60)
    print("  NETSHIELD ASYNC FIREWALL SYSTEM v2.0.0 - KERNEL CORE")
    print("=" * 60)
    
    fw = NetShieldFirewall()
    try:
        asyncio.run(fw.run_firewall())
    except KeyboardInterrupt:
        logging.info("🔴 NetShield Firewall siber güvenlik yöneticisi tarafından kapatıldı.")