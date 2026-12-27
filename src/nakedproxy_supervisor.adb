------------------------------------------------------------------------------
--  NakedProxy_Supervisor — Body (Zero Heap, O(1), In-Place Init)           --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

package body NakedProxy_Supervisor is

   Conn_Slot_Stride_Bytes : constant Positive := 64;

   procedure Init
     (S         : out Supervisor_Table;
      Max_RAM_B : Unsigned_64)
   is
   begin
      Init_Slab (S.Slab, Slot_Bytes => Conn_Slot_Stride_Bytes, Max_RAM_B => Max_RAM_B);
      for C in Chunk_Index loop
         for L in Local_Index loop
            S.Data (C) (L).Active        := False;
            S.Data (C) (L).Phase         := Phase_Closed;
            S.Data (C) (L).Last_Fault    := Fault_None;
            S.Data (C) (L).Restart_Count := 0;
            S.Data (C) (L).Backend_ID    := 0;
            S.Data (C) (L).Bytes_In      := 0;
            S.Data (C) (L).Bytes_Out     := 0;
            S.Data (C) (L).Deadline_Ms   := 0;
         end loop;
      end loop;
      S.Total_Opens   := 0;
      S.Total_Closes  := 0;
      S.Total_Faults  := 0;
      S.Total_Restart := 0;
   end Init;

   procedure Open_Conn
     (S          : in out Supervisor_Table;
      Owner      : Owner_ID;
      Backend_ID : Unsigned_16;
      Now_Ms     : Unsigned_64;
      Timeout_Ms : Unsigned_64;
      Handle     : out Slab_Handle;
      Ok         : out Boolean)
   is
      Deadline : constant Unsigned_64 :=
        (if Now_Ms <= Unsigned_64'Last - Timeout_Ms
         then Now_Ms + Timeout_Ms
         else Unsigned_64'Last);
   begin
      Alloc_Slot (S.Slab, Owner, Handle, Ok);
      if not Ok then
         return;
      end if;

      S.Data (Handle.Chunk_Idx) (Handle.Local_Idx) :=
        (Active        => True,
         Phase         => Phase_TLS_ClientHello,
         Last_Fault    => Fault_None,
         Restart_Count => 0,
         Backend_ID    => Backend_ID,
         Bytes_In      => 0,
         Bytes_Out     => 0,
         Deadline_Ms   => Deadline);

      if S.Total_Opens < Unsigned_64'Last then
         S.Total_Opens := S.Total_Opens + 1;
      end if;
   end Open_Conn;

   procedure Close_Conn
     (S      : in out Supervisor_Table;
      Handle : Slab_Handle;
      Closed : out Boolean)
   is
   begin
      Closed := False;
      if not Is_Live (S, Handle) then
         return;
      end if;

      S.Data (Handle.Chunk_Idx) (Handle.Local_Idx) := (others => <>);
      Free_Slot (S.Slab, Handle, Closed);
      if Closed and then S.Total_Closes < Unsigned_64'Last then
         S.Total_Closes := S.Total_Closes + 1;
      end if;
   end Close_Conn;

   procedure Isolate_And_Restart
     (S          : in out Supervisor_Table;
      Old_Handle : Slab_Handle;
      Fault      : Fault_Code;
      Now_Ms     : Unsigned_64;
      Timeout_Ms : Unsigned_64;
      New_Handle : out Slab_Handle;
      Restarted  : out Boolean)
   is
      Old_Owner    : Owner_ID    := No_Owner;
      Old_Backend  : Unsigned_16 := 0;
      Old_Restarts : Unsigned_32 := 0;
      Freed        : Boolean     := False;
      Alloc_OK     : Boolean     := False;
   begin
      New_Handle := Null_Handle;
      Restarted  := False;
      if not Is_Live (S, Old_Handle) then
         return;
      end if;

      Old_Owner    := Slot_Owner (S.Slab, Old_Handle);
      Old_Backend  := S.Data (Old_Handle.Chunk_Idx) (Old_Handle.Local_Idx).Backend_ID;
      Old_Restarts := S.Data (Old_Handle.Chunk_Idx) (Old_Handle.Local_Idx).Restart_Count;

      --  Zeroize & free old handle first (bumps Generation -> kills stale refs).
      S.Data (Old_Handle.Chunk_Idx) (Old_Handle.Local_Idx) := (others => <>);
      Free_Slot (S.Slab, Old_Handle, Freed);
      if not Freed then
         return;
      end if;

      if S.Total_Faults < Unsigned_64'Last then
         S.Total_Faults := S.Total_Faults + 1;
      end if;

      Alloc_Slot (S.Slab, Old_Owner, New_Handle, Alloc_OK);
      if not Alloc_OK then
         return;
      end if;

      S.Data (New_Handle.Chunk_Idx) (New_Handle.Local_Idx) :=
        (Active        => True,
         Phase         => Phase_TLS_ClientHello,
         Last_Fault    => Fault,
         Restart_Count => (if Old_Restarts < Unsigned_32'Last then Old_Restarts + 1 else Old_Restarts),
         Backend_ID    => Old_Backend,
         Bytes_In      => 0,
         Bytes_Out     => 0,
         Deadline_Ms   => (if Now_Ms <= Unsigned_64'Last - Timeout_Ms
                           then Now_Ms + Timeout_Ms
                           else Unsigned_64'Last));

      if S.Total_Restart < Unsigned_64'Last then
         S.Total_Restart := S.Total_Restart + 1;
      end if;
      Restarted := True;
   end Isolate_And_Restart;

end NakedProxy_Supervisor;
