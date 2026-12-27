------------------------------------------------------------------------------
--  NakedProxy_Supervisor — Erlang-Style Per-Connection Bare-Metal Supervisor--
--                                                                          --
--  Built directly on NakedCore.Memory.Chunk_Slab (SPARK_Mode => On, Pure): --
--    * 0 bytes allocated when idle; grows up to 262,144 connections in     --
--      1,024-slot chunks and auto-reclaims empty chunks immediately.       --
--    * Generation-tagged Slab_Handle ensures a fault or restart on ONE     --
--      connection can never corrupt, alias, or stall any other connection. --
------------------------------------------------------------------------------
pragma SPARK_Mode (On);

with Interfaces;                  use Interfaces;
with NakedCore.Memory.Chunk_Slab; use NakedCore.Memory.Chunk_Slab;

package NakedProxy_Supervisor is
   pragma Pure;

   type Conn_Phase is
     (Phase_Closed,
      Phase_TLS_ClientHello,
      Phase_TLS_Established,
      Phase_HTTP_Upgrade,
      Phase_Proxying,
      Phase_WebSocket);

   type Fault_Code is
     (Fault_None,
      Fault_Bad_TLS_Record,
      Fault_Bad_HTTP_Header,
      Fault_Bad_WS_Frame,
      Fault_Payload_Too_Large,
      Fault_Idle_Timeout);

   type Conn_Entry is record
      Active        : Boolean     := False;
      Phase         : Conn_Phase  := Phase_Closed;
      Last_Fault    : Fault_Code  := Fault_None;
      Restart_Count : Unsigned_32 := 0;
      Backend_ID    : Unsigned_16 := 0;
      Bytes_In      : Unsigned_64 := 0;
      Bytes_Out     : Unsigned_64 := 0;
      Deadline_Ms   : Unsigned_64 := 0;
   end record;

   type Conn_Chunk_Data is array (Local_Index) of Conn_Entry;
   type Conn_Data_Table is array (Chunk_Index) of Conn_Chunk_Data;

   type Supervisor_Table is record
      Slab          : Chunk_Slab_Allocator;
      Data          : Conn_Data_Table;
      Total_Opens   : Unsigned_64 := 0;
      Total_Closes  : Unsigned_64 := 0;
      Total_Faults  : Unsigned_64 := 0;
      Total_Restart : Unsigned_64 := 0;
   end record;

   function Ready (S : Supervisor_Table) return Boolean is
     (Slab_Well_Formed (S.Slab) and then S.Slab.Initialized);

   function Active_Conns (S : Supervisor_Table) return Natural is
     (S.Slab.Active_Slots);

   function Allocated_Chunks (S : Supervisor_Table) return Chunk_Count_Type is
     (S.Slab.Alloc_Chunks);

   function Is_Live (S : Supervisor_Table; H : Slab_Handle) return Boolean is
     (Is_Valid_Handle (S.Slab, H)
      and then S.Data (H.Chunk_Idx) (H.Local_Idx).Active);

   procedure Init
     (S         : out Supervisor_Table;
      Max_RAM_B : Unsigned_64)
     with Post => Ready (S)
                  and then Active_Conns (S) = 0
                  and then Allocated_Chunks (S) = 0;

   procedure Open_Conn
     (S          : in out Supervisor_Table;
      Owner      : Owner_ID;
      Backend_ID : Unsigned_16;
      Now_Ms     : Unsigned_64;
      Timeout_Ms : Unsigned_64;
      Handle     : out Slab_Handle;
      Ok         : out Boolean)
     with Pre  => Ready (S),
          Post => Ready (S)
                  and then (if Ok then
                               Is_Live (S, Handle)
                               and then Active_Conns (S) = Active_Conns (S'Old) + 1
                            else
                               not Handle.Valid
                               and then Active_Conns (S) = Active_Conns (S'Old));

   procedure Close_Conn
     (S      : in out Supervisor_Table;
      Handle : Slab_Handle;
      Closed : out Boolean)
     with Pre  => Ready (S),
          Post => Ready (S)
                  and then (if Closed then
                               not Is_Live (S, Handle)
                               and then Active_Conns (S) + 1 = Active_Conns (S'Old)
                            else
                               Active_Conns (S) = Active_Conns (S'Old));

   --  Erlang-style isolated restart: resets ONLY this connection slot, bumps
   --  its generation handle (invalidating all stale references), and returns
   --  a fresh handle for the restarted state machine. Neighbors untouched.
   procedure Isolate_And_Restart
     (S          : in out Supervisor_Table;
      Old_Handle : Slab_Handle;
      Fault      : Fault_Code;
      Now_Ms     : Unsigned_64;
      Timeout_Ms : Unsigned_64;
      New_Handle : out Slab_Handle;
      Restarted  : out Boolean)
     with Pre  => Ready (S),
          Post => Ready (S)
                  and then (if Restarted then
                               not Is_Live (S, Old_Handle)
                               and then Is_Live (S, New_Handle)
                               and then Active_Conns (S) = Active_Conns (S'Old)
                            else
                               not New_Handle.Valid);

end NakedProxy_Supervisor;
