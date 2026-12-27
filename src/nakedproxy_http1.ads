------------------------------------------------------------------------------
--  NakedProxy_HTTP1 — Zero-Copy Minimal HTTP/1.1 & WebSocket Upgrade Parser--
--                                                                          --
--  SPARK_Mode => On, Pure, zero heap. Extracts slices directly inside the  --
--  caller's RX buffer (Path, Host, Sec-WebSocket-Key, Upgrade flag).       --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces; use Interfaces;

package NakedProxy_HTTP1 is
   pragma Pure;

   subtype HTTP_Byte is Unsigned_8;
   type HTTP_Buffer is array (Natural range <>) of HTTP_Byte;

   type Slice is record
      First : Natural := 1;
      Last  : Natural := 0;
   end record;

   Empty_Slice : constant Slice := (First => 1, Last => 0);

   function Slice_Len (S : Slice) return Natural is
     (if S.Last >= S.First then S.Last - S.First + 1 else 0);

   type HTTP_Status is
     (HTTP_OK,
      HTTP_Incomplete,
      HTTP_Bad_Request);

   type HTTP_Request is record
      Is_GET         : Boolean := False;
      Is_WS_Upgrade  : Boolean := False;
      Path           : Slice   := Empty_Slice;
      Host           : Slice   := Empty_Slice;
      WS_Key         : Slice   := Empty_Slice;
      Header_End_Pos : Natural := 0;
   end record;

   --  Zero-copy parser: locates \r\n\r\n and returns offsets inside Buf.
   procedure Parse_Request
     (Buf    : HTTP_Buffer;
      Req    : out HTTP_Request;
      Status : out HTTP_Status)
     with Pre => Buf'First = 1;

   --  Minimal HTTP/1.1 101 Switching Protocols response builder.
   procedure Build_WS_Upgrade_Response
     (Accept_B64 : String;
      Out_Buf    : out HTTP_Buffer;
      Out_Len    : out Natural)
     with Pre => Out_Buf'First = 1 and then Out_Buf'Length >= 160;

end NakedProxy_HTTP1;
