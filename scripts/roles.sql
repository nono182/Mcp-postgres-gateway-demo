-- Run once as a superuser / database owner, then set real passwords outside of git:
--   ALTER ROLE mcp_app PASSWORD '...';  ALTER ROLE mcp_approver PASSWORD '...';
CREATE ROLE mcp_app LOGIN;
CREATE ROLE mcp_approver LOGIN;
