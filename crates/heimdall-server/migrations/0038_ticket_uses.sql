-- Tickets of other kinds share the join tickets' table: `room` says
-- what a ticket is for. A contact ticket's is `contact:` and the
-- account's id.
--
-- Who used a ticket that counts one use for each sender, however often
-- it is asked about: a contact ticket.
CREATE TABLE ticket_uses (
    ticket INTEGER NOT NULL,
    who    TEXT NOT NULL,
    PRIMARY KEY (ticket, who)
);
