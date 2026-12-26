# Hyperion IMS, VectorCore IMS and Kamailio IMS

**Which parts of the call do you want to run together?** That is the most useful starting point for choosing between these three approaches.

Hyperion brings mobile registration, call routing, voice applications, audio relay and management into one service. VectorCore packages network roles as independent programs. Kamailio gives operators modules and a routing language for building their own call paths.

[What changed in Hyperion](docs/RESILIENCE.md) | [Install Hyperion](docs/INSTALL.md) | [Try a call](docs/HYPERION.md#run-the-temporary-lab)

## Follow one incoming call

A subscriber has two desk phones. Both ring. One answers. The subscriber transfers the caller to a colleague.

**Hyperion** can do that inside a single service. The registrar finds the phones, call control tracks the ringing branches, and the built-in media relay keeps audio with the answering phone. The telephony application server checks the transfer request. You can follow the implementation through [ring groups](internal/accounts/forks.go), [encrypted audio](internal/app/accounts_forks_srtp_test.go) and [Home Voice transfers](internal/app/tas_home_voice_transfer_test.go).

**VectorCore** gives the operator separate programs for registration and call control. Its [status table](https://github.com/vectorcore-mobile/vectorcore-IMS/blob/46ba748ff5727353f028651ab29a675898ec9b3e/README.md#status) describes parallel ringing for shared numbers, media through RTPengine and calls through an Asterisk telephony application server. It distinguishes real-phone lab results from software tests. Its shared-number example involves several SIMs, a different setup from Hyperion’s desk-phone example.

**Kamailio** lets the operator decide how these stages fit together. The [serving registrar](https://www.kamailio.org/docs/modules/6.1.x/modules/ims_registrar_scscf.html) handles registrations. The [ISC module](https://www.kamailio.org/docs/modules/6.1.x/modules/ims_isc.html) can route requests to an application server according to subscriber rules. The [RTPengine module](https://www.kamailio.org/docs/modules/6.1.x/modules/rtpengine.html) lets the routing script control the media relay. The operator chooses the service logic for ringing and transfers.

## Engineering choices

| Operator decision | Hyperion IMS | VectorCore IMS | Kamailio IMS |
| --- | --- | --- | --- |
| How do I deploy call control? | Run the P-CSCF, I-CSCF and S-CSCF together or select the roles a node runs. | Deploy separate Go programs for the CSCFs and gateway functions. | Load IMS modules and define the behaviour of each SIP proxy in routing scripts. |
| Where does the audio go? | Use the [built-in relay](internal/media/media.go) or an existing RTPengine. | The documented P-CSCF integration controls RTPengine. | The RTPengine module can select among multiple relay sets. |
| Where do subscriber features run? | The [built-in application server](internal/tas) handles voicemail, waiting, diversion and transfers. Extend it with [call scripts](docs/SCRIPTS.md). | The S-CSCF uses subscriber rules to select application servers. The project documents an Asterisk integration. | Combine SIP routing logic with the application servers selected through ISC. |
| How can the network recover? | [Node pools and replicated registrations](docs/CLUSTER.md), with separate handling for heartbeats and slower state updates. | The project documents restoring S-CSCF registrations from the HSS after a restart. | The [dispatcher module](https://www.kamailio.org/docs/modules/6.1.x/modules/dispatcher.html) can probe destinations and select alternatives. Registration recovery depends on the wider design. |
| How do I operate it? | One service can expose a web console, API, health checks and metrics for the combined roles. | Individual programs have role-specific configurations and management interfaces. | Operators select modules, routing scripts and monitoring integrations to fit the deployment. |

## Which approach fits?

- **Hyperion IMS** suits teams that want to run a complete first call with a small number of separately managed services. Co-located roles share one process. A process restart can still interrupt active calls.
- **VectorCore IMS** suits teams that need independent deployment and restart boundaries for network functions, or dedicated emergency and interconnect roles.
- **Kamailio IMS** suits teams that already operate SIP infrastructure and want direct control over routing policy, integrations and server selection.

## Evidence and scope

This comparison uses the Hyperion source in this release, [VectorCore IMS at 46ba748](https://github.com/vectorcore-mobile/vectorcore-IMS/tree/46ba748ff5727353f028651ab29a675898ec9b3e) and the [Kamailio stable module catalogue](https://www.kamailio.org/docs/modules/stable/) for [6.1.x](https://www.kamailio.org/docs/modules/6.1.x/). Reviewed 26 December 2026.

These are documented deployment choices. The three projects have not been benchmarked here on identical hardware, handsets and workloads. No throughput, security or availability ranking follows from this comparison.

The [Hyperion interoperability report](docs/TESTS.md) describes earlier simulated LTE calls with several packet cores. The VectorCore entry there uses the **VectorCore packet core with Hyperion IMS**. It is a different exercise from comparing the two IMS implementations.
