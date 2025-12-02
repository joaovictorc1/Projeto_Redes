import unittest
from unittest.mock import patch, MagicMock, mock_open
import sys
import os
import time
from datetime import datetime
from collections import defaultdict

# Add parent directory to path to import analise_trafego
sys.path.append(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import analise_trafego

class TestAnaliseTrafego(unittest.TestCase):

    def setUp(self):
        # Reset global state before each test
        analise_trafego.dados_janela = defaultdict(lambda: defaultdict(lambda: {'ENTRADA': 0, 'SAÍDA': 0}))
        analise_trafego.inicio_janela = time.time()
        # Ensure we don't accidentally write to the real CSV
        self.mock_csv_path = "mock_trafego.csv"
        analise_trafego.ARQUIVO_CSV = self.mock_csv_path

    def tearDown(self):
        # Clean up if any file was actually created (should not happen if mocked correctly)
        if os.path.exists(self.mock_csv_path):
            os.remove(self.mock_csv_path)

    @patch("analise_trafego.open", new_callable=mock_open)
    @patch("analise_trafego.csv.writer")
    def test_inicializar_csv_new_file(self, mock_writer, mock_file):
        """Test inicializar_csv when file does not exist"""
        analise_trafego.inicializar_csv()

        mock_file.assert_called_with(self.mock_csv_path, "x", newline="", encoding="utf-8")
        mock_writer.return_value.writerow.assert_called_with(
            ["Timestamp", "IP", "Protocolo", "Tráfego Entrada", "Tráfego Saída"]
        )

    @patch("analise_trafego.open")
    def test_inicializar_csv_existing_file(self, mock_file):
        """Test inicializar_csv when file already exists"""
        mock_file.side_effect = FileExistsError
        # Should catch FileExistsError and do nothing
        analise_trafego.inicializar_csv()
        mock_file.assert_called_once()

    @patch("analise_trafego.salvar_e_resetar_janela")
    def test_processa_pacote_window_expired(self, mock_save):
        """Test that window data is saved and reset when time expires"""
        analise_trafego.inicio_janela = time.time() - (analise_trafego.JANELA_SEGUNDOS + 1)

        # Mock a packet
        mock_packet = MagicMock()
        mock_packet.haslayer.return_value = True
        mock_packet.__getitem__.return_value.src = "1.2.3.4"
        mock_packet.__getitem__.return_value.dst = "5.6.7.8"

        analise_trafego.processa_pacote(mock_packet)

        mock_save.assert_called_once()

    def test_processa_pacote_ignore_non_ip(self):
        """Test that non-IP packets are ignored"""
        mock_packet = MagicMock()
        # haslayer(IP) returns False
        mock_packet.haslayer.side_effect = lambda layer: layer != analise_trafego.IP

        analise_trafego.processa_pacote(mock_packet)

        self.assertEqual(len(analise_trafego.dados_janela), 0)

    def test_processa_pacote_ignore_irrelevant_ip(self):
        """Test that packets not involving SERVER_IP are ignored"""
        mock_packet = MagicMock()
        mock_packet.haslayer.return_value = True
        mock_packet.__getitem__.return_value.src = "1.1.1.1"
        mock_packet.__getitem__.return_value.dst = "2.2.2.2"
        # Ensure SERVER_IP is different
        analise_trafego.SERVER_IP = "192.168.1.27"

        analise_trafego.processa_pacote(mock_packet)

        self.assertEqual(len(analise_trafego.dados_janela), 0)

    def test_processa_pacote_incoming_traffic(self):
        """Test processing of incoming traffic (dst == SERVER_IP)"""
        server_ip = analise_trafego.SERVER_IP
        client_ip = "10.0.0.1"
        packet_len = 100

        mock_packet = MagicMock()
        mock_packet.haslayer.side_effect = lambda layer: True # Has IP, TCP, etc.
        mock_packet.__getitem__.return_value.src = client_ip
        mock_packet.__getitem__.return_value.dst = server_ip
        mock_packet.__len__.return_value = packet_len

        # Determine protocol as TCP (first check in processa_pacote)
        # In processa_pacote:
        # if pacote.haslayer(TCP): ...

        # We need to simulate haslayer correctly for protocol detection
        def haslayer_side_effect(layer):
            if layer == analise_trafego.IP: return True
            if layer == analise_trafego.TCP: return True
            return False
        mock_packet.haslayer.side_effect = haslayer_side_effect

        analise_trafego.processa_pacote(mock_packet)

        self.assertEqual(analise_trafego.dados_janela[client_ip]["TCP"]["ENTRADA"], packet_len)
        self.assertEqual(analise_trafego.dados_janela[client_ip]["TCP"]["SAÍDA"], 0)

    def test_processa_pacote_outgoing_traffic(self):
        """Test processing of outgoing traffic (src == SERVER_IP)"""
        server_ip = analise_trafego.SERVER_IP
        client_ip = "10.0.0.1"
        packet_len = 200

        mock_packet = MagicMock()
        mock_packet.__getitem__.return_value.src = server_ip
        mock_packet.__getitem__.return_value.dst = client_ip
        mock_packet.__len__.return_value = packet_len

        # UDP Protocol
        def haslayer_side_effect(layer):
            if layer == analise_trafego.IP: return True
            if layer == analise_trafego.TCP: return False
            if layer == analise_trafego.UDP: return True
            return False
        mock_packet.haslayer.side_effect = haslayer_side_effect

        analise_trafego.processa_pacote(mock_packet)

        self.assertEqual(analise_trafego.dados_janela[client_ip]["UDP"]["ENTRADA"], 0)
        self.assertEqual(analise_trafego.dados_janela[client_ip]["UDP"]["SAÍDA"], packet_len)

    def test_processa_pacote_other_protocol(self):
        """Test processing of traffic with other protocols"""
        server_ip = analise_trafego.SERVER_IP
        client_ip = "10.0.0.1"

        mock_packet = MagicMock()
        mock_packet.__getitem__.return_value.src = client_ip
        mock_packet.__getitem__.return_value.dst = server_ip
        mock_packet.__len__.return_value = 50

        # Other Protocol
        def haslayer_side_effect(layer):
            if layer == analise_trafego.IP: return True
            return False
        mock_packet.haslayer.side_effect = haslayer_side_effect

        analise_trafego.processa_pacote(mock_packet)

        self.assertEqual(analise_trafego.dados_janela[client_ip]["Outro"]["ENTRADA"], 50)

    @patch("analise_trafego.open", new_callable=mock_open)
    @patch("analise_trafego.csv.writer")
    @patch("analise_trafego.os.system")
    @patch("builtins.print")
    def test_salvar_e_resetar_janela(self, mock_print, mock_system, mock_writer, mock_file):
        """Test saving data to CSV and resetting window"""
        # Setup some data
        analise_trafego.dados_janela["10.0.0.1"]["TCP"]["ENTRADA"] = 100
        analise_trafego.dados_janela["10.0.0.1"]["TCP"]["SAÍDA"] = 200

        old_inicio = analise_trafego.inicio_janela

        analise_trafego.salvar_e_resetar_janela()

        # Check if file was opened in append mode
        mock_file.assert_called_with(self.mock_csv_path, "a", newline="", encoding="utf-8")

        # Check if row was written
        # Cannot easily check timestamp as it is generated inside
        args, _ = mock_writer.return_value.writerow.call_args
        self.assertEqual(args[0][1], "10.0.0.1")
        self.assertEqual(args[0][2], "TCP")
        self.assertEqual(args[0][3], 100)
        self.assertEqual(args[0][4], 200)

        # Check if data was cleared
        self.assertEqual(len(analise_trafego.dados_janela), 0)

        # Check if timer was reset
        self.assertNotEqual(analise_trafego.inicio_janela, old_inicio)

    @patch("analise_trafego.open")
    @patch("analise_trafego.os.system")
    @patch("builtins.print")
    def test_salvar_e_resetar_janela_permission_error(self, mock_print, mock_system, mock_file):
        """Test handling of PermissionError during save"""
        mock_file.side_effect = PermissionError

        # Should not raise exception
        analise_trafego.salvar_e_resetar_janela()

        # Should print warning (we can verify if print was called with warning message if needed)
        # The code prints the status which contains "[AVISO]"
        found_aviso = False
        for call in mock_print.call_args_list:
            if "FALHA AO SALVAR" in str(call):
                found_aviso = True
                break
        self.assertTrue(found_aviso)

    @patch("builtins.input", side_effect=["0"])
    @patch("analise_trafego.get_if_list", return_value=["eth0", "lo"])
    @patch("builtins.print")
    def test_escolher_interface_linux(self, mock_print, mock_get_if_list, mock_input):
        """Test interface selection on non-Windows (or fallback)"""
        # We need to ensure scapy.arch.windows.get_windows_if_list fails or is not used
        # Since we are likely on Linux in this env, it might fail by default or we mock it to fail

        with patch.dict(sys.modules, {'scapy.arch.windows': None}):
             iface = analise_trafego.escolher_interface()
             self.assertEqual(iface, "eth0")

    @patch("builtins.input", side_effect=["99"])
    @patch("analise_trafego.get_if_list", return_value=["eth0"])
    @patch("sys.exit")
    def test_escolher_interface_invalid_input(self, mock_exit, mock_get_if_list, mock_input):
        """Test invalid interface selection exits"""
        with patch.dict(sys.modules, {'scapy.arch.windows': None}):
             analise_trafego.escolher_interface()
             mock_exit.assert_called_with(1)

if __name__ == "__main__":
    unittest.main()
