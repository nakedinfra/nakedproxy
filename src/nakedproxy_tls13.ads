------------------------------------------------------------------------------
--  NakedProxy_TLS13 — Minimal SPARK-Safe TLS 1.3 Foundation (RFC 8446)     --
--                                                                          --
--  Built directly on SPARKNaCl (X25519 + Ed25519 + ChaCha20-Poly1305 +     --
--  HKDF + SHA-256). Cipher suite: TLS_CHACHA20_POLY1305_SHA256 (0x1303).   --
--  Idle per-connection TLS state is ~112 bytes (vs 10-30+ KiB OpenSSL).    --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces; use Interfaces;
with SPARKNaCl;  use SPARKNaCl;

package NakedProxy_TLS13 is
   pragma Pure;

   TLS13_Version             : constant Unsigned_16 := 16#0304#;
   Suite_ChaCha20_Poly1305   : constant Unsigned_16 := 16#1303#;
   Group_X25519              : constant Unsigned_16 := 16#001D#;
   Ext_Server_Name           : constant Unsigned_16 := 16#0000#;
   Ext_Key_Share             : constant Unsigned_16 := 16#0033#;
   Ext_Supported_Versions    : constant Unsigned_16 := 16#002B#;

   subtype IV_12    is Byte_Seq (0 .. 11);
   subtype Key_32   is Bytes_32;
   subtype Rand_32  is Bytes_32;
   subtype SNI_Buf  is Byte_Seq (0 .. 63);

   --  Compact per-connection TLS 1.3 symmetric state (~112 bytes total!).
   type TLS_Session_State is record
      Established : Boolean     := False;
      Client_Key  : Key_32      := (others => 0);
      Client_IV   : IV_12       := (others => 0);
      Client_Seq  : Unsigned_64 := 0;
      Server_Key  : Key_32      := (others => 0);
      Server_IV   : IV_12       := (others => 0);
      Server_Seq  : Unsigned_64 := 0;
   end record;

   type ClientHello_Info is record
      Has_TLS13          : Boolean     := False;
      Has_ChaCha20_Suite : Boolean     := False;
      Has_X25519_Share   : Boolean     := False;
      Has_SNI            : Boolean     := False;
      Client_Random      : Rand_32     := (others => 0);
      Peer_X25519_Pub    : Key_32      := (others => 0);
      SNI_Len            : Natural     := 0;
      SNI_Bytes          : SNI_Buf     := (others => 0);
   end record;

   type TLS_Parse_Status is
     (TLS_OK,
      TLS_Incomplete,
      TLS_Bad_Handshake);

   --  RFC 8446 Section 7.1: HKDF-Expand-Label (SHA-256 via SPARKNaCl.HKDF).
   procedure HKDF_Expand_Label
     (Secret  : Key_32;
      Label   : String;
      Context : Byte_Seq;
      Out_Key : out Byte_Seq)
     with Pre => Label'Length in 1 .. 32
                 and then Context'Length <= 64
                 and then Out_Key'First = 0
                 and then Out_Key'Length in 1 .. 64;

   --  Derive traffic Key (32 B) and IV (12 B) from a TLS 1.3 traffic secret.
   procedure Derive_Traffic_Keys
     (Traffic_Secret : Key_32;
      Traffic_Key    : out Key_32;
      Traffic_IV     : out IV_12);

   --  RFC 8446 Section 5.3: per-record nonce = IV XOR 64-bit big-endian seq.
   function Build_Record_Nonce
     (Base_IV : IV_12;
      Seq_Num : Unsigned_64) return IV_12;

   --  Zero-copy parser for a raw TLS 1.3 ClientHello handshake message body
   --  (starting at byte 0 = handshake type 0x01).
   procedure Parse_Client_Hello
     (Msg    : Byte_Seq;
      Info   : out ClientHello_Info;
      Status : out TLS_Parse_Status)
     with Pre => Msg'First = 0;

end NakedProxy_TLS13;
