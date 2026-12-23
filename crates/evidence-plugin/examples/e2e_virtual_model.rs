// SPDX-License-Identifier: Apache-2.0
//! Two-node end-to-end fixture: a plugin whose virtual model `e2e-virtual`
//! answers a chat request by making one nested model call through the host and
//! returning that call's answer (and its `usage`) as its own
//! (Mesh-LLM/capsules-plugin#619). `E2E_VIRTUAL_INNER_MODEL` names the model
//! the nested call asks. Used by `scripts/e2e-two-node.sh` only.

use mesh_llm_plugin::{
    plugin_manifest, plugin_server_info, HostInferenceRequest, PluginMetadata, PluginRuntime,
    SimplePlugin, VirtualModelInvocation, VirtualModelResponse, VirtualModelRouter,
};

const PLUGIN_ID: &str = "e2e-virtual";
const MODEL_ID: &str = "e2e-virtual";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let inner = std::env::var("E2E_VIRTUAL_INNER_MODEL").unwrap_or_else(|_| "e2e-model".into());
    let manifest = plugin_manifest()
        .item(mesh_llm_plugin::virtual_model(MODEL_ID, "answer"))
        .build();
    let metadata = PluginMetadata::new(
        PLUGIN_ID,
        "1.0.0",
        plugin_server_info(
            PLUGIN_ID,
            "1.0.0",
            "e2e virtual model",
            "Two-node test fixture: one nested model call per request",
            None::<String>,
        ),
    )
    .with_manifest(manifest);

    let mut router = VirtualModelRouter::new();
    router.add_json(
        mesh_llm_plugin::operation_with_schema(
            "answer",
            "Answer by one nested call",
            Default::default(),
        ),
        move |invocation: VirtualModelInvocation, context| {
            let inner = inner.clone();
            Box::pin(async move {
                let mut request = invocation.request.clone();
                request["model"] = inner.clone().into();
                let response = context
                    .infer(HostInferenceRequest {
                        model_id: inner,
                        single_model_only: true,
                        target_node_id: None,
                        request,
                        timeout_ms: Some(120_000),
                    })
                    .await?;
                Ok(VirtualModelResponse {
                    status_code: response.status_code,
                    body: response.body,
                    headers: Vec::new(),
                    event_stream: false,
                })
            })
        },
    );

    PluginRuntime::run(SimplePlugin::new(metadata).with_virtual_model_router(router)).await
}
