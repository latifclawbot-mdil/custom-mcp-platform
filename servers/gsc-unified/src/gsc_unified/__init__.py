"""One Google Search Console MCP server: four read tools and four write tools.

Why one package? Because the gateway (LiteLLM) should see a single Search
Console provider endpoint whose tools it can allow or deny per key, instead of
two endpoints that each expose half the provider. Read and write stay
*separately authorised inside* the server: two distinct allowlists, two distinct
credentials, two registries, and a single dispatch gate that decides which of
them a call is routed to.

The isolation properties of the two original servers are preserved, not merged
away. What changes is only the packaging: one process, one endpoint, one
``tools/list``.
"""

__version__ = "0.1.0"
