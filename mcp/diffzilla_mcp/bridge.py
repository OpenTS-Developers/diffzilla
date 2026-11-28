"""Official-SDK stdio bridge to an existing shared HTTP host."""

from contextlib import asynccontextmanager

import httpx2
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from mcp.server import Server
from mcp.server.stdio import stdio_server

from . import __version__
from .server import INSTRUCTIONS, token_from_environment, validate_url


def make_bridge(url, token_environment, mode="auto"):
    validate_url(url)
    token = token_from_environment(token_environment)
    if mode not in ("auto", "legacy", "2026-07-28"):
        raise ValueError("Unsupported upstream protocol mode")

    @asynccontextmanager
    async def lifespan(server):
        async with httpx2.AsyncClient(headers={"Authorization": "Bearer " + token}, trust_env=False,
                                      timeout=httpx2.Timeout(30.0, read=300.0)) as http:
            async with Client(streamable_http_client(url, http_client=http), mode=mode, cache=None) as upstream:
                yield upstream

    async def list_tools(ctx, params):
        return await ctx.lifespan_context.list_tools(cursor=params.cursor if params else None, cache_mode="bypass")

    async def call_tool(ctx, params):
        return await ctx.lifespan_context.call_tool(params.name, params.arguments,
                                                    input_responses=params.input_responses,
                                                    request_state=params.request_state)

    async def list_resources(ctx, params):
        return await ctx.lifespan_context.list_resources(cursor=params.cursor if params else None, cache_mode="bypass")

    async def read_resource(ctx, params):
        return await ctx.lifespan_context.read_resource(params.uri, input_responses=params.input_responses,
                                                        request_state=params.request_state, cache_mode="bypass")

    return Server("diffzilla-stdio-bridge", version=__version__, instructions=INSTRUCTIONS, lifespan=lifespan,
                  on_list_tools=list_tools, on_call_tool=call_tool, on_list_resources=list_resources,
                  on_read_resource=read_resource)


async def bridge(url, token_environment, mode="auto"):
    server = make_bridge(url, token_environment, mode)
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())
