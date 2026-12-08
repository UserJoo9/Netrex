"""Server-to-server migration: identity/roles, LAN discovery, conflict probes,
pairing, data bundle and the network take-over.

A box is either ``active`` (serves DHCP, owns the client gateway IP, NATs) or
``standby`` (installed, dashboard up, touches nothing on the LAN). A new
install that finds a live server stays in standby until an admin pairs it with
the running server and takes the network over. See ``Structure_README.md``
(Server migration) for the protocol.
"""
