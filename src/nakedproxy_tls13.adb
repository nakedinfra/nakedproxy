------------------------------------------------------------------------------
--  NakedProxy_TLS13 — Body (SPARK_Mode => On, uses SPARKNaCl.HKDF)         --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with SPARKNaCl.HKDF;

package body NakedProxy_TLS13 is

   function Read_U16 (B : Byte_Seq; Off : N32) return Unsigned_16 is
     (Shift_Left (Unsigned_16 (B (Off)), 8) or Unsigned_16 (B (Off + 1)))
     with Pre => Off + 1 <= B'Last;

   function Read_U24 (B : Byte_Seq; Off : N32) return N32 is
     (N32 (Shift_Left (Unsigned_32 (B (Off)), 16)
           or Shift_Left (Unsigned_32 (B (Off + 1)), 8)
           or Unsigned_32 (B (Off + 2))))
     with Pre => Off + 2 <= B'Last;

   procedure HKDF_Expand_Label
     (Secret  : Key_32;
      Label   : String;
      Context : Byte_Seq;
      Out_Key : out Byte_Seq)
   is
      Full_Prefix : constant String := "tls13 ";
      Label_Len   : constant N32 := N32 (Full_Prefix'Length + Label'Length);
      Ctx_Len     : constant N32 := N32 (Context'Length);
      Info_Len    : constant N32 := 2 + 1 + Label_Len + 1 + Ctx_Len;
      Info        : Byte_Seq (0 .. Info_Len - 1) := (others => 0);
      Pos         : N32 := 0;
      OKM         : SPARKNaCl.HKDF.OKM_Seq (0 .. Out_Key'Length - 1);
   begin
      --  uint16 length
      Info (0) := Byte (Shift_Right (Unsigned_16 (Out_Key'Length), 8) and 16#FF#);
      Info (1) := Byte (Unsigned_16 (Out_Key'Length) and 16#FF#);
      --  opaque label<7..255> = "tls13 " + Label
      Info (2) := Byte (Label_Len);
      Pos := 3;
      for I in Full_Prefix'Range loop
         Info (Pos) := Byte (Character'Pos (Full_Prefix (I)));
         Pos := Pos + 1;
      end loop;
      for I in Label'Range loop
         Info (Pos) := Byte (Character'Pos (Label (I)));
         Pos := Pos + 1;
      end loop;
      --  opaque context<0..255>
      Info (Pos) := Byte (Ctx_Len);
      Pos := Pos + 1;
      if Context'Length > 0 then
         for I in Context'Range loop
            Info (Pos) := Context (I);
            Pos := Pos + 1;
         end loop;
      end if;

      SPARKNaCl.HKDF.Expand (OKM => OKM, PRK => Secret, Info => Info);
      for I in Out_Key'Range loop
         Out_Key (I) := OKM (I);
      end loop;
   end HKDF_Expand_Label;

   procedure Derive_Traffic_Keys
     (Traffic_Secret : Key_32;
      Traffic_Key    : out Key_32;
      Traffic_IV     : out IV_12)
   is
      Empty_Ctx : constant Byte_Seq (1 .. 0) := (others => 0);
   begin
      HKDF_Expand_Label (Traffic_Secret, "key", Empty_Ctx, Traffic_Key);
      HKDF_Expand_Label (Traffic_Secret, "iv",  Empty_Ctx, Traffic_IV);
   end Derive_Traffic_Keys;

   function Build_Record_Nonce
     (Base_IV : IV_12;
      Seq_Num : Unsigned_64) return IV_12
   is
      Res : IV_12 := Base_IV;
   begin
      for I in 0 .. 7 loop
         declare
            Shift_Amt : constant Natural := (7 - I) * 8;
            Seq_Byte  : constant Byte := Byte (Shift_Right (Seq_Num, Shift_Amt) and 16#FF#);
         begin
            Res (4 + N32 (I)) := Base_IV (4 + N32 (I)) xor Seq_Byte;
         end;
      end loop;
      return Res;
   end Build_Record_Nonce;

   procedure Parse_Client_Hello
     (Msg    : Byte_Seq;
      Info   : out ClientHello_Info;
      Status : out TLS_Parse_Status)
   is
      Pos      : N32 := 0;
      Body_Len : N32 := 0;
   begin
      Info   := (others => <>);
      Status := TLS_Incomplete;

      if Msg'Length < 4 then
         return;
      end if;

      --  Byte 0 must be HandshakeType.client_hello (0x01)
      if Msg (0) /= 16#01# then
         Status := TLS_Bad_Handshake;
         return;
      end if;

      Body_Len := Read_U24 (Msg, 1);
      if Body_Len < 38 then
         Status := TLS_Bad_Handshake;
         return;
      end if;
      if Msg'Length < 4 + Body_Len then
         return;
      end if;

      --  legacy_version (2B) + random (32B)
      Pos := 4;
      Pos := Pos + 2;
      for I in 0 .. 31 loop
         Info.Client_Random (N32 (I)) := Msg (Pos + N32 (I));
      end loop;
      Pos := Pos + 32;

      --  legacy_session_id
      if Pos >= 4 + Body_Len then
         Status := TLS_Bad_Handshake;
         return;
      end if;
      declare
         SID_Len : constant N32 := N32 (Msg (Pos));
      begin
         Pos := Pos + 1;
         if SID_Len > 32 or else Pos + SID_Len > 4 + Body_Len then
            Status := TLS_Bad_Handshake;
            return;
         end if;
         Pos := Pos + SID_Len;
      end;

      --  cipher_suites (2B length + 2B entries)
      if Pos + 2 > 4 + Body_Len then
         Status := TLS_Bad_Handshake;
         return;
      end if;
      declare
         CS_Len : constant N32 := N32 (Read_U16 (Msg, Pos));
         CS_End : N32;
      begin
         Pos := Pos + 2;
         if CS_Len = 0 or else (CS_Len mod 2) /= 0 or else Pos + CS_Len > 4 + Body_Len then
            Status := TLS_Bad_Handshake;
            return;
         end if;
         CS_End := Pos + CS_Len;
         while Pos + 1 < CS_End loop
            if Read_U16 (Msg, Pos) = Suite_ChaCha20_Poly1305 then
               Info.Has_ChaCha20_Suite := True;
            end if;
            Pos := Pos + 2;
         end loop;
      end;

      --  legacy_compression_methods
      if Pos >= 4 + Body_Len then
         Status := TLS_Bad_Handshake;
         return;
      end if;
      declare
         CM_Len : constant N32 := N32 (Msg (Pos));
      begin
         Pos := Pos + 1;
         if Pos + CM_Len > 4 + Body_Len then
            Status := TLS_Bad_Handshake;
            return;
         end if;
         Pos := Pos + CM_Len;
      end;

      --  extensions
      if Pos + 2 > 4 + Body_Len then
         Status := TLS_OK;
         return;
      end if;
      declare
         Ext_Total : constant N32 := N32 (Read_U16 (Msg, Pos));
         Ext_End   : N32;
      begin
         Pos := Pos + 2;
         if Pos + Ext_Total > 4 + Body_Len then
            Status := TLS_Bad_Handshake;
            return;
         end if;
         Ext_End := Pos + Ext_Total;

         while Pos + 4 <= Ext_End loop
            declare
               EType : constant Unsigned_16 := Read_U16 (Msg, Pos);
               ELen  : constant N32 := N32 (Read_U16 (Msg, Pos + 2));
               EData : constant N32 := Pos + 4;
            begin
               if EData + ELen > Ext_End then
                  Status := TLS_Bad_Handshake;
                  return;
               end if;

               if EType = Ext_Supported_Versions and then ELen >= 3 then
                  declare
                     VLen : constant N32 := N32 (Msg (EData));
                     VP   : N32 := EData + 1;
                  begin
                     while VP + 1 < EData + ELen and then VP + 1 < EData + 1 + VLen loop
                        if Read_U16 (Msg, VP) = TLS13_Version then
                           Info.Has_TLS13 := True;
                        end if;
                        VP := VP + 2;
                     end loop;
                  end;

               elsif EType = Ext_Server_Name and then ELen >= 5 then
                  declare
                     List_Len  : constant N32 := N32 (Read_U16 (Msg, EData));
                     Name_Type : constant Byte := Msg (EData + 2);
                     Name_Len  : constant N32 := N32 (Read_U16 (Msg, EData + 3));
                  begin
                     pragma Unreferenced (List_Len);
                     if Name_Type = 0
                       and then Name_Len in 1 .. 64
                       and then EData + 5 + Name_Len <= EData + ELen
                     then
                        Info.Has_SNI := True;
                        Info.SNI_Len := Natural (Name_Len);
                        for I in 0 .. Name_Len - 1 loop
                           Info.SNI_Bytes (I) := Msg (EData + 5 + I);
                        end loop;
                     end if;
                  end;

               elsif EType = Ext_Key_Share and then ELen >= 6 then
                  declare
                     KS_Total : constant N32 := N32 (Read_U16 (Msg, EData));
                     KP       : N32 := EData + 2;
                     KS_End   : constant N32 :=
                       (if EData + 2 + KS_Total <= EData + ELen
                        then EData + 2 + KS_Total
                        else EData + ELen);
                  begin
                     while KP + 4 <= KS_End loop
                        declare
                           Grp  : constant Unsigned_16 := Read_U16 (Msg, KP);
                           KLen : constant N32 := N32 (Read_U16 (Msg, KP + 2));
                        begin
                           if KP + 4 + KLen > KS_End then
                              exit;
                           end if;
                           if Grp = Group_X25519 and then KLen = 32 then
                              Info.Has_X25519_Share := True;
                              for I in 0 .. 31 loop
                                 Info.Peer_X25519_Pub (N32 (I)) := Msg (KP + 4 + N32 (I));
                              end loop;
                           end if;
                           KP := KP + 4 + KLen;
                        end;
                     end loop;
                  end;
               end if;

               Pos := EData + ELen;
            end;
         end loop;
      end;

      Status := TLS_OK;
   end Parse_Client_Hello;

end NakedProxy_TLS13;
