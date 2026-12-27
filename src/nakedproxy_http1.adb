------------------------------------------------------------------------------
--  NakedProxy_HTTP1 — Zero-Copy Body                                       --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedProxy_HTTP1 is

   function To_Lower (B : HTTP_Byte) return HTTP_Byte is
     (if B in Character'Pos ('A') .. Character'Pos ('Z')
      then B + 32
      else B);

   function Match_CI
     (Buf    : HTTP_Buffer;
      First  : Natural;
      Prefix : String) return Boolean
   is
   begin
      if First < Buf'First or else First + Prefix'Length - 1 > Buf'Last then
         return False;
      end if;
      for I in 0 .. Prefix'Length - 1 loop
         if To_Lower (Buf (First + I)) /=
            To_Lower (HTTP_Byte (Character'Pos (Prefix (Prefix'First + I))))
         then
            return False;
         end if;
      end loop;
      return True;
   end Match_CI;

   function Trim_Slice
     (Buf   : HTTP_Buffer;
      First : Natural;
      Last  : Natural) return Slice
   is
      F : Natural := First;
      L : Natural := Last;
   begin
      while F <= L and then F <= Buf'Last and then (Buf (F) = 32 or else Buf (F) = 9) loop
         F := F + 1;
      end loop;
      while L >= F and then L >= Buf'First and then (Buf (L) = 32 or else Buf (L) = 9) loop
         exit when L = 0;
         L := L - 1;
      end loop;
      if F > L then
         return Empty_Slice;
      end if;
      return (First => F, Last => L);
   end Trim_Slice;

   procedure Parse_Request
     (Buf    : HTTP_Buffer;
      Req    : out HTTP_Request;
      Status : out HTTP_Status)
   is
      Hdr_End   : Natural := 0;
      Line_Start : Natural := 1;
      Line_End   : Natural := 0;
      Has_Upgrade_Hdr : Boolean := False;
      Has_WS_Key      : Boolean := False;
   begin
      Req    := (others => <>);
      Status := HTTP_Incomplete;

      if Buf'Length < 4 then
         return;
      end if;

      --  Locate \r\n\r\n terminator
      for I in Buf'First .. Buf'Last - 3 loop
         if Buf (I) = 13 and then Buf (I + 1) = 10
           and then Buf (I + 2) = 13 and then Buf (I + 3) = 10
         then
            Hdr_End := I + 3;
            exit;
         end if;
      end loop;

      if Hdr_End = 0 then
         return;
      end if;

      Req.Header_End_Pos := Hdr_End;

      --  Parse request line: "GET /path HTTP/1.1\r\n"
      for I in Buf'First .. Hdr_End - 1 loop
         if Buf (I) = 13 and then Buf (I + 1) = 10 then
            Line_End := I - 1;
            exit;
         end if;
      end loop;

      if Line_End < Buf'First + 13 then
         Status := HTTP_Bad_Request;
         return;
      end if;

      if Match_CI (Buf, Buf'First, "GET ") then
         Req.Is_GET := True;
         declare
            P_Start : constant Natural := Buf'First + 4;
            P_End   : Natural := 0;
         begin
            for I in P_Start .. Line_End loop
               if Buf (I) = 32 then
                  P_End := I - 1;
                  exit;
               end if;
            end loop;
            if P_End < P_Start then
               Status := HTTP_Bad_Request;
               return;
            end if;
            Req.Path := (First => P_Start, Last => P_End);
         end;
      else
         Status := HTTP_Bad_Request;
         return;
      end if;

      --  Scan header lines zero-copy
      Line_Start := Line_End + 3;
      while Line_Start + 1 <= Hdr_End loop
         exit when Buf (Line_Start) = 13 and then Buf (Line_Start + 1) = 10;

         Line_End := Line_Start;
         while Line_End + 1 <= Hdr_End loop
            exit when Buf (Line_End) = 13 and then Buf (Line_End + 1) = 10;
            Line_End := Line_End + 1;
         end loop;

         declare
            Val_Last : constant Natural := (if Line_End > Line_Start then Line_End - 1 else 0);
         begin
            if Match_CI (Buf, Line_Start, "host:") and then Val_Last >= Line_Start + 5 then
               Req.Host := Trim_Slice (Buf, Line_Start + 5, Val_Last);
            elsif Match_CI (Buf, Line_Start, "upgrade:") and then Val_Last >= Line_Start + 8 then
               declare
                  S : constant Slice := Trim_Slice (Buf, Line_Start + 8, Val_Last);
               begin
                  if Slice_Len (S) = 9 and then Match_CI (Buf, S.First, "websocket") then
                     Has_Upgrade_Hdr := True;
                  end if;
               end;
            elsif Match_CI (Buf, Line_Start, "sec-websocket-key:")
              and then Val_Last >= Line_Start + 18
            then
               Req.WS_Key := Trim_Slice (Buf, Line_Start + 18, Val_Last);
               Has_WS_Key := Slice_Len (Req.WS_Key) > 0;
            end if;
         end;

         exit when Line_End + 2 > Hdr_End;
         Line_Start := Line_End + 2;
      end loop;

      Req.Is_WS_Upgrade := Has_Upgrade_Hdr and then Has_WS_Key;
      Status            := HTTP_OK;
   end Parse_Request;

   procedure Build_WS_Upgrade_Response
     (Accept_B64 : String;
      Out_Buf    : out HTTP_Buffer;
      Out_Len    : out Natural)
   is
      Pos : Natural := 0;

      procedure Emit (S : String) is
      begin
         for I in S'Range loop
            exit when Pos >= Out_Buf'Length;
            Pos := Pos + 1;
            Out_Buf (Pos) := HTTP_Byte (Character'Pos (S (I)));
         end loop;
      end Emit;
   begin
      Out_Buf := (others => 0);
      Emit ("HTTP/1.1 101 Switching Protocols" & ASCII.CR & ASCII.LF);
      Emit ("Upgrade: websocket" & ASCII.CR & ASCII.LF);
      Emit ("Connection: Upgrade" & ASCII.CR & ASCII.LF);
      Emit ("Sec-WebSocket-Accept: ");
      Emit (Accept_B64);
      Emit (ASCII.CR & ASCII.LF & ASCII.CR & ASCII.LF);
      Out_Len := Pos;
   end Build_WS_Upgrade_Response;

end NakedProxy_HTTP1;
