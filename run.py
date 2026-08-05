import socket
import os
import sys
from app import app

def obter_ip_local():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except:
        return "127.0.0.1"

if getattr(sys, 'frozen', False):
    base_path = sys._MEIPASS if hasattr(sys, '_MEIPASS') else os.path.dirname(sys.executable)
else:
    base_path = os.path.dirname(os.path.abspath(__file__))

os.chdir(base_path)

ip_maquina = obter_ip_local()
porta = 5000  # alterar

print(f"Servidor rodando em: http://{ip_maquina}:{porta}")

app.run(
    host=ip_maquina,
    port=porta,
    debug=False
)
