package org.nexus.android.bridge.workspace

import org.json.JSONArray
import org.json.JSONObject

/**
 * Canonical Workspace v2 JSON codec facade for Layer 1 portable `workspace.json`.
 * Strictly encodes and decodes Workspace v2 (`schema_version = 2`).
 */
object WorkspaceJsonCodec {
    fun encode(doc: WorkspaceDocument, indentSpaces: Int = 2): String =
        WorkspaceJsonEncoder.encode(doc, indentSpaces)

    fun decode(rawJson: String): WorkspaceDocument =
        WorkspaceJsonDecoder.decode(rawJson)

    fun encodeNodeConfig(node: NodeConfig): String =
        WorkspaceJsonEncoder.encodeNode(node).toString()

    fun decodeNodeConfig(rawJson: String): NodeConfig =
        runCatching { WorkspaceJsonDecoder.decodeNode(ExactJsonParser.parseObject(rawJson)) }
            .getOrDefault(NodeConfig())

    internal fun encodeOutbound(ob: WorkspaceOutbound): JSONObject = WorkspaceJsonEncoder.encodeOutbound(ob)
    internal fun decodeOutbound(obj: JSONObject): WorkspaceOutbound = WorkspaceJsonDecoder.decodeOutbound(obj)
    internal fun decodeOutbound(rawJson: String): WorkspaceOutbound =
        WorkspaceJsonDecoder.decodeOutbound(ExactJsonParser.parseObject(rawJson))

    internal fun encodeGroup(g: WorkspaceGroup): JSONObject = WorkspaceJsonEncoder.encodeGroup(g)
    internal fun decodeGroup(obj: JSONObject): WorkspaceGroup = WorkspaceJsonDecoder.decodeGroup(obj)

    internal fun encodeSubscription(s: SubscriptionItem): JSONObject = WorkspaceJsonEncoder.encodeSubscription(s)
    internal fun decodeSubscription(obj: JSONObject): SubscriptionItem = WorkspaceJsonDecoder.decodeSubscription(obj)

    internal fun encodeRoutingScheme(sc: RoutingSchemeItem): JSONObject = WorkspaceJsonEncoder.encodeRoutingScheme(sc)
    internal fun decodeRoutingScheme(obj: JSONObject): RoutingSchemeItem = WorkspaceJsonDecoder.decodeRoutingScheme(obj)

    internal fun encodeDns(d: DnsConfig): JSONObject = WorkspaceJsonEncoder.encodeDns(d)
    internal fun decodeDns(obj: JSONObject): DnsConfig = WorkspaceJsonDecoder.decodeDns(obj)

    internal fun encodeRuleSetAsset(a: RuleSetAsset): JSONObject = WorkspaceJsonEncoder.encodeRuleSetAsset(a)
    internal fun decodeRuleSetAsset(obj: JSONObject): RuleSetAsset = WorkspaceJsonDecoder.decodeRuleSetAsset(obj)

    internal fun encodeHttpClient(hc: WorkspaceHttpClient): JSONObject = WorkspaceJsonEncoder.encodeHttpClient(hc)
    internal fun decodeHttpClient(obj: JSONObject): WorkspaceHttpClient = WorkspaceJsonDecoder.decodeHttpClient(obj)

    internal fun encodeRawConfig(rc: RawConfigItem): JSONObject = WorkspaceJsonEncoder.encodeRawConfig(rc)
    internal fun decodeRawConfig(obj: JSONObject): RawConfigItem = WorkspaceJsonDecoder.decodeRawConfig(obj)

    internal fun toJsonStringArray(items: List<String>): JSONArray = WorkspaceJsonEncoder.toJsonStringArray(items)
    internal fun toJsonStringMap(map: Map<String, String>): JSONObject = WorkspaceJsonEncoder.toJsonStringMap(map)
    internal fun readStringList(arr: JSONArray?): List<String> = WorkspaceJsonDecoder.readStringList(arr)
    internal fun readStringMap(obj: JSONObject?): Map<String, String> = WorkspaceJsonDecoder.readStringMap(obj)
}
