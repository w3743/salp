# Salp IM workspace preview

Start the desktop edition with the bundled official plugins, then open the IM
console entry and choose “打开独立聊天页”. The workspace is served on
`im.salp.localhost` using the same local port. It is not advertised to peers
and is not a remotely mountable plugin page. Its JavaScript and CSS are local
embedded assets, tested against a combined 20 KiB gzip budget.

The workspace can display stored incoming direct messages, manually sync a
configured sealed offline mailbox, and deposit an outgoing message for a
configured recipient. A successful deposit is not a delivery or read receipt.
Outgoing preview entries only last for the current page session. Local group
creation and current group details are available; this is not cross-device
group delivery. The existing group encryption endpoint is not exposed by the
workspace.

Follow-up work: live direct messaging and durable outgoing history; remote
group invitations, approvals and delivery; edits, reactions, attachments and
voice; two-device verification. This preview does not replace those protocol
and lifecycle changes.
