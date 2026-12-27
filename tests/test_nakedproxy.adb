with Ada.Text_IO;               use Ada.Text_IO;
with Interfaces;                use Interfaces;
with SPARKNaCl;                 use SPARKNaCl;
with NakedCore.Memory.Chunk_Slab; use NakedCore.Memory.Chunk_Slab;
with NakedProxy_Supervisor;     use NakedProxy_Supervisor;
with NakedProxy_TLS13;          use NakedProxy_TLS13;
with NakedProxy_HTTP1;          use NakedProxy_HTTP1;

procedure Test_NakedProxy is
   type Sup_Ptr is access Supervisor_Table;
   Sup : constant Sup_Ptr := new Supervisor_Table;

   procedure Assert (Cond : Boolean; Msg : String) is
   begin
      if not Cond then
         Put_Line ("[FAIL] " & Msg);
         raise Program_Error with Msg;
      end if;
   end Assert;

   --  1. Test NakedCore Chunk_Slab dynamic growth, isolation & isolated restart
   procedure Test_Supervisor is
      H1, H2, H_New : Slab_Handle;
      Ok, Closed, Restarted : Boolean;
      Handles : array (1 .. 2_500) of Slab_Handle;
   begin
      Init (Sup.all, Max_RAM_B => 64 * 1024 * 1024);
      Assert (Active_Conns (Sup.all) = 0, "idle active conns must be 0");
      Assert (Allocated_Chunks (Sup.all) = 0, "idle chunks must be 0");

      Open_Conn (Sup.all, Owner => 1, Backend_ID => 6379, Now_Ms => 100, Timeout_Ms => 5_000, Handle => H1, Ok => Ok);
      Assert (Ok and then Is_Live (Sup.all, H1), "H1 open");
      Open_Conn (Sup.all, Owner => 2, Backend_ID => 8080, Now_Ms => 100, Timeout_Ms => 5_000, Handle => H2, Ok => Ok);
      Assert (Ok and then Is_Live (Sup.all, H2), "H2 open");

      --  Isolate & restart H1 -> old handle dead, H2 completely untouched!
      Isolate_And_Restart
        (Sup.all, H1, Fault_Bad_WS_Frame, 200, 5_000, H_New, Restarted);
      Assert (Restarted, "H1 restart ok");
      Assert (not Is_Live (Sup.all, H1), "old H1 handle invalidated");
      Assert (Is_Live (Sup.all, H_New), "new H1 handle live");
      Assert (Sup.Data (H_New.Chunk_Idx) (H_New.Local_Idx).Restart_Count = 1, "restart count = 1");
      Assert (Is_Live (Sup.all, H2), "neighbor H2 untouched");
      Assert (Active_Conns (Sup.all) = 2, "active count preserved across restart");

      Close_Conn (Sup.all, H_New, Closed); Assert (Closed, "close H_New");
      Close_Conn (Sup.all, H2, Closed);    Assert (Closed, "close H2");
      Assert (Allocated_Chunks (Sup.all) = 0, "chunk auto-reclaimed to 0");

      --  Grow dynamically across 3 chunks (2,500 conns), then auto-reclaim all 3!
      for I in Handles'Range loop
         Open_Conn (Sup.all, Owner_ID (I mod 16 + 1), 8080, 1000, 5000, Handles (I), Ok);
         Assert (Ok, "bulk open");
      end loop;
      Assert (Active_Conns (Sup.all) = 2_500, "2500 active conns");
      Assert (Allocated_Chunks (Sup.all) = 3, "3 dynamic chunks allocated");

      for I in Handles'Range loop
         Close_Conn (Sup.all, Handles (I), Closed);
         Assert (Closed, "bulk close");
      end loop;
      Assert (Active_Conns (Sup.all) = 0, "0 active after close");
      Assert (Allocated_Chunks (Sup.all) = 0, "3/3 chunks auto-reclaimed");
      Put_Line ("[PASS] Supervisor (Chunk_Slab growth, isolated restart, auto-reclaim)");
   end Test_Supervisor;

   --  2. Test TLS 1.3 Key Schedule (SPARKNaCl.HKDF) + Nonce XOR + ClientHello parser
   procedure Test_TLS13 is
      Secret : constant Key_32 := (others => 16#42#);
      K1, K2 : Key_32;
      IV1, IV2 : IV_12;
      N0, N1 : IV_12;

      --  Minimal TLS 1.3 ClientHello with ChaCha20-Poly1305, supported_versions=0x0304,
      --  SNI="ws.naked.io", and X25519 key_share (32 bytes of 0xAB).
      CH : constant Byte_Seq (0 .. 110) :=
        (0 => 16#01#, 1 => 16#00#, 2 => 16#00#, 3 => 16#6B#, -- type + len=107
         4 => 16#03#, 5 => 16#03#,                            -- legacy_version
         6 .. 37 => 16#11#,                                   -- client_random
         38 => 16#00#,                                        -- session_id len=0
         39 => 16#00#, 40 => 16#02#, 41 => 16#13#, 42 => 16#03#, -- cipher: 0x1303
         43 => 16#01#, 44 => 16#00#,                          -- compression: null
         45 => 16#00#, 46 => 16#40#,                          -- extensions len=64
         --  supported_versions (type=0x002B, len=3, list_len=2, 0x0304) = 7 B (47..53)
         47 => 16#00#, 48 => 16#2B#, 49 => 16#00#, 50 => 16#03#,
         51 => 16#02#, 52 => 16#03#, 53 => 16#04#,
         --  server_name (type=0x0000, len=16, list=14, host=0, name_len=11, "ws.naked.io") = 20 B (54..73)
         54 => 16#00#, 55 => 16#00#, 56 => 16#00#, 57 => 16#10#,
         58 => 16#00#, 59 => 16#0E#, 60 => 16#00#, 61 => 16#00#, 62 => 16#0B#,
         63 => Character'Pos ('w'), 64 => Character'Pos ('s'), 65 => Character'Pos ('.'),
         66 => Character'Pos ('n'), 67 => Character'Pos ('a'), 68 => Character'Pos ('k'),
         69 => Character'Pos ('e'), 70 => Character'Pos ('d'), 71 => Character'Pos ('.'),
         72 => Character'Pos ('i'), 73 => Character'Pos ('o'),
         --  key_share (type=0x0033, len=38, list=36, X25519=0x001D, klen=32, 32x0xAB) = 42 B (74..115 -> wait 110!)
         others => 0);
      pragma Unreferenced (CH);
      CH_Buf : Byte_Seq (0 .. 115) := (others => 0);
      Info   : ClientHello_Info;
      St     : TLS_Parse_Status;
   begin
      Derive_Traffic_Keys (Secret, K1, IV1);
      Derive_Traffic_Keys (Secret, K2, IV2);
      Assert (K1 = K2 and then IV1 = IV2, "deterministic HKDF-Expand-Label");
      N0 := Build_Record_Nonce (IV1, 0);
      N1 := Build_Record_Nonce (IV1, 1);
      Assert (N0 = IV1, "nonce seq=0 equals IV");
      Assert (N1 (11) = (IV1 (11) xor 1), "nonce seq=1 XORs last byte");

      --  Populate exact ClientHello buffer
      CH_Buf (0) := 16#01#; CH_Buf (1) := 16#00#; CH_Buf (2) := 16#00#; CH_Buf (3) := 16#70#; -- len=112
      CH_Buf (4) := 16#03#; CH_Buf (5) := 16#03#;
      for I in 6 .. 37 loop CH_Buf (N32 (I)) := 16#11#; end loop;
      CH_Buf (38) := 0;
      CH_Buf (39) := 0; CH_Buf (40) := 2; CH_Buf (41) := 16#13#; CH_Buf (42) := 16#03#;
      CH_Buf (43) := 1; CH_Buf (44) := 0;
      CH_Buf (45) := 0; CH_Buf (46) := 69; -- 7 + 20 + 42 = 69
      --  supported_versions (47..53)
      CH_Buf (47) := 0; CH_Buf (48) := 16#2B#; CH_Buf (49) := 0; CH_Buf (50) := 3;
      CH_Buf (51) := 2; CH_Buf (52) := 16#03#; CH_Buf (53) := 16#04#;
      --  server_name "ws.naked.io" (54..73)
      CH_Buf (54) := 0; CH_Buf (55) := 0; CH_Buf (56) := 0; CH_Buf (57) := 16;
      CH_Buf (58) := 0; CH_Buf (59) := 14; CH_Buf (60) := 0; CH_Buf (61) := 0; CH_Buf (62) := 11;
      declare
         Host : constant String := "ws.naked.io";
      begin
         for I in Host'Range loop
            CH_Buf (63 + N32 (I - Host'First)) := Byte (Character'Pos (Host (I)));
         end loop;
      end;
      --  key_share X25519 (74..115)
      CH_Buf (74) := 0; CH_Buf (75) := 16#33#; CH_Buf (76) := 0; CH_Buf (77) := 38;
      CH_Buf (78) := 0; CH_Buf (79) := 36;
      CH_Buf (80) := 0; CH_Buf (81) := 16#1D#; CH_Buf (82) := 0; CH_Buf (83) := 32;
      for I in 84 .. 115 loop CH_Buf (N32 (I)) := 16#AB#; end loop;

      Parse_Client_Hello (CH_Buf, Info, St);
      Assert (St = TLS_OK, "ClientHello parse OK");
      Assert (Info.Has_TLS13, "TLS 1.3 detected");
      Assert (Info.Has_ChaCha20_Suite, "ChaCha20-Poly1305 suite detected");
      Assert (Info.Has_SNI and then Info.SNI_Len = 11, "SNI detected");
      Assert (Info.Has_X25519_Share and then Info.Peer_X25519_Pub (0) = 16#AB#, "X25519 share detected");
      Put_Line ("[PASS] TLS 1.3 (SPARKNaCl HKDF-Expand-Label, nonce XOR, ClientHello SNI+X25519)");
   end Test_TLS13;

   --  3. Test zero-copy HTTP/1.1 + WebSocket Upgrade parser & 101 builder
   procedure Test_HTTP1 is
      Raw_Str : constant String :=
        "GET /ws/live HTTP/1.1" & ASCII.CR & ASCII.LF &
        "Host: ws.naked.io" & ASCII.CR & ASCII.LF &
        "Upgrade: websocket" & ASCII.CR & ASCII.LF &
        "Connection: Upgrade" & ASCII.CR & ASCII.LF &
        "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==" & ASCII.CR & ASCII.LF &
        ASCII.CR & ASCII.LF;
      Buf : HTTP_Buffer (1 .. Raw_Str'Length);
      Req : HTTP_Request;
      St  : HTTP_Status;
      Out_B : HTTP_Buffer (1 .. 256);
      Out_L : Natural;
   begin
      for I in Raw_Str'Range loop
         Buf (I - Raw_Str'First + 1) := HTTP_Byte (Character'Pos (Raw_Str (I)));
      end loop;
      Parse_Request (Buf, Req, St);
      Assert (St = HTTP_OK, "HTTP parse OK");
      Assert (Req.Is_GET and then Req.Is_WS_Upgrade, "WS upgrade detected");
      Assert (Slice_Len (Req.Path) = 8, "path /ws/live");
      Assert (Slice_Len (Req.Host) = 11, "host ws.naked.io");
      Assert (Slice_Len (Req.WS_Key) = 24, "Sec-WebSocket-Key length 24");

      Build_WS_Upgrade_Response ("s3pPLMBiTxaQ9kYGzzhZRbK+xOo=", Out_B, Out_L);
      Assert (Out_L > 90, "101 Switching Protocols response built");
      Put_Line ("[PASS] HTTP/1.1 (zero-copy GET/Host/Upgrade/WS-Key + 101 response)");
   end Test_HTTP1;
begin
   Test_Supervisor;
   Test_TLS13;
   Test_HTTP1;
   Put_Line ("[ALL PASS] NakedProxy foundation verified.");
end Test_NakedProxy;
