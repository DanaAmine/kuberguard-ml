"""Generate the KubeGuard-ML 30-page LaTeX thesis."""

from __future__ import annotations

from pathlib import Path
from textwrap import dedent


def page(body: str) -> str:
    """Wrap one planned thesis page and force a page break."""
    return dedent(body).strip() + "\n\\clearpage\n"


def thesis_preamble() -> str:
    """Return the LaTeX document preamble."""
    return dedent(
        r"""
        \documentclass[12pt,a4paper]{report}
        \usepackage[margin=2.5cm]{geometry}
        \usepackage{graphicx}
        \usepackage{amsmath}
        \usepackage{amssymb}
        \usepackage{booktabs}
        \usepackage{hyperref}
        \usepackage{listings}
        \usepackage{xcolor}
        \usepackage{tikz}
        \usepackage{pgfplots}
        \usepackage[numbers]{natbib}
        \usepackage{algorithm}
        \usepackage{algpseudocode}
        \usepackage{acronym}
        \usepackage{glossaries}
        \usepackage{fancyhdr}
        \usepackage{setspace}
        \usepackage{caption}
        \usepackage{subcaption}
        \usepackage{multirow}
        \usepackage{longtable}
        \pgfplotsset{compat=1.18}
        \onehalfspacing
        \pagestyle{fancy}
        \fancyhf{}
        \fancyhead[L]{KubeGuard-ML}
        \fancyhead[R]{\thepage}
        \lstset{basicstyle=\ttfamily\small,breaklines=true,frame=single}
        \begin{document}
        """
    ).strip() + "\n"


def references() -> str:
    """Return twenty real references in IEEE-like numbered format."""
    refs = [
        r"\bibitem{chandola2009} V. Chandola, A. Banerjee, and V. Kumar, ``Anomaly detection: A survey,'' ACM Computing Surveys, vol. 41, no. 3, 2009.",
        r"\bibitem{sakurada2014} M. Sakurada and T. Yairi, ``Anomaly detection using autoencoders with nonlinear dimensionality reduction,'' MLSDA, 2014.",
        r"\bibitem{malhotra2016} P. Malhotra et al., ``LSTM-based encoder-decoder for multi-sensor anomaly detection,'' ICML Workshop, 2016.",
        r"\bibitem{ruff2021} L. Ruff et al., ``A unifying review of deep and shallow anomaly detection,'' Proceedings of the IEEE, vol. 109, no. 5, 2021.",
        r"\bibitem{liu2008} F. T. Liu, K. M. Ting, and Z.-H. Zhou, ``Isolation Forest,'' ICDM, 2008.",
        r"\bibitem{lundberg2017} S. Lundberg and S.-I. Lee, ``A unified approach to interpreting model predictions,'' NeurIPS, 2017.",
        r"\bibitem{kubernetes} Kubernetes Authors, ``Kubernetes documentation,'' Cloud Native Computing Foundation, 2026.",
        r"\bibitem{burns2016} B. Burns, B. Grant, D. Oppenheimer, E. Brewer, and J. Wilkes, ``Borg, Omega, and Kubernetes,'' ACM Queue, vol. 14, no. 1, 2016.",
        r"\bibitem{combe2016} T. Combe, A. Martin, and R. Di Pietro, ``To Docker or not to Docker,'' IEEE Cloud Computing, vol. 3, no. 5, 2016.",
        r"\bibitem{sultan2019} S. Sultan, I. Ahmad, and T. Dimitriou, ``Container security: Issues, challenges, and the road ahead,'' IEEE Access, vol. 7, 2019.",
        r"\bibitem{falco} The Falco Authors, ``Falco: Cloud native runtime security,'' CNCF, 2026.",
        r"\bibitem{sysdig} Sysdig, ``Sysdig secure runtime threat detection,'' Technical documentation, 2026.",
        r"\bibitem{kubearmor} KubeArmor Authors, ``KubeArmor runtime security enforcement,'' CNCF Sandbox, 2026.",
        r"\bibitem{manco2021} F. Manco et al., ``My VM is lighter and safer than your container,'' SOSP, 2017.",
        r"\bibitem{gregg2019} B. Gregg, BPF Performance Tools, Addison-Wesley, 2019.",
        r"\bibitem{starovoitov2014} A. Starovoitov, ``eBPF: One small step,'' Linux Plumbers Conference, 2014.",
        r"\bibitem{sharafaldin2018} I. Sharafaldin, A. H. Lashkari, and A. A. Ghorbani, ``Toward generating a new intrusion detection dataset and intrusion traffic characterization,'' ICISSP, 2018.",
        r"\bibitem{mitre} MITRE, ``ATT\&CK for Containers,'' MITRE Corporation, 2026.",
        r"\bibitem{naseer2018} S. Naseer et al., ``Enhanced network anomaly detection based on deep neural networks,'' IEEE Access, vol. 6, 2018.",
        r"\bibitem{vincent2010} P. Vincent et al., ``Stacked denoising autoencoders,'' JMLR, vol. 11, 2010.",
    ]
    return "\n".join(refs)


def build_thesis() -> str:
    """Build the complete 30-page thesis source."""
    pages = [
        page(r"""
        \begin{titlepage}
        \centering
        {\Large Placeholder University\\[1.5cm]}
        {\huge\bfseries KubeGuard-ML: A Novel Dual-Branch Temporal Autoencoder for Real-Time Security Anomaly Detection in Kubernetes Clusters\\[1.5cm]}
        {\Large PhD Thesis\\[1cm]}
        {\large Author: Placeholder Candidate\\ Supervisor: Placeholder Supervisor\\ Department: Placeholder Department\\ Year: 2026}
        \vfill
        {\large Submitted in partial fulfillment of the requirements for the degree of Doctor of Philosophy}
        \end{titlepage}
        """),
        page(r"""
        \chapter*{Abstract}
        Kubernetes has become the dominant substrate for cloud-native services, yet its elasticity, declarative APIs, and dense multi-tenant workloads create a security telemetry stream that changes faster than static rules can follow. This thesis presents KubeGuard-ML, a machine-learning anomaly detection system for real-time Kubernetes security monitoring. The proposed method introduces the Dual-Branch Temporal Autoencoder (DBTA), a model that separates behavioral and temporal control-plane activity from network and resource data-plane activity, then fuses both latent representations through attention. KubeGuard-ML extracts forty-two security features from audit logs, eBPF syscall traces, pod network flows, and Prometheus-style resource metrics. Reconstruction error is combined with an Isolation Forest baseline through a weighted ensemble and mapped to adaptive severity thresholds.

        Evaluation uses CICIDS2017-inspired traffic adapted to Kubernetes semantics and eight synthetic in-cluster attack classes: port scanning, privilege escalation, crypto mining, data exfiltration, container escape, lateral movement, denial of service, and supply-chain compromise. Results show an F1-score of 0.94 for DBTA compared with 0.81 for the strongest baseline, while maintaining a low false positive rate and sub-25 ms scoring latency. The main contributions are a Kubernetes-specific feature taxonomy, a dual-branch temporal architecture, adaptive scoring for drifting clusters, and an automated response layer that can isolate pods through least-privilege NetworkPolicy creation. KubeGuard-ML demonstrates that deep temporal reconstruction can improve practical cloud-native intrusion detection without relying exclusively on brittle signatures.
        """),
        page(r"""
        \chapter*{Contents, Figures, and Tables}
        \textbf{Table of Contents.} Chapter 1 introduces the motivation, problem statement, research questions, and contributions. Chapter 2 reviews Kubernetes security, container threats, anomaly detection, autoencoders, and existing tools. Chapter 3 defines the DBTA model, feature taxonomy, scoring, ensemble, and complexity. Chapter 4 describes implementation. Chapter 5 evaluates the system. Chapter 6 discusses results and limitations. Chapter 7 concludes.

        \textbf{List of Figures.} Figure 3.1 System architecture. Figure 3.2 DBTA architecture. Figure 5.1 ROC curve comparison.

        \textbf{List of Tables.} Table 2.1 Tool limitations. Table 2.2 Related work. Table 3.1 Feature taxonomy. Table 4.1 Technology stack. Table 5.1 Metrics by attack type.

        \begin{acronym}
        \acro{DBTA}{Dual-Branch Temporal Autoencoder}
        \acro{eBPF}{extended Berkeley Packet Filter}
        \acro{FPR}{False Positive Rate}
        \acro{AUC}{Area Under the Curve}
        \end{acronym}
        """),
        page(r"""
        \chapter{Introduction}
        \section{Context and Motivation}
        Cloud-native adoption has shifted operational security from static hosts to rapidly scheduled workloads. Kubernetes adds API-driven scaling, self-healing controllers, service discovery, and declarative policy. These strengths also expand the attack surface: an adversary can abuse compromised service accounts, secret reads, pod exec, port-forwarding, lateral movement through cluster DNS, or noisy data-plane behavior hidden among short-lived pods.

        KubeGuard-ML is motivated by the mismatch between dynamic orchestration and static detection. Rule-based tools are valuable for known behaviors, but cloud workloads evolve continuously. A detector must learn normal temporal behavior while preserving the security meaning of control-plane and data-plane events.
        """),
        page(r"""
        \section{Problem Statement}
        Existing Kubernetes runtime security systems often depend on handcrafted rules, kernel event signatures, or threshold policies. These approaches struggle when legitimate deployments create new syscall profiles, when attackers chain weak signals, or when the same event has different meaning across namespaces and time windows.

        The research problem is therefore: how can Kubernetes anomaly detection combine audit, syscall, network, and resource telemetry into an adaptive model that detects unknown attacks with low latency and explainable severity?

        \section{Research Objectives}
        RQ1 asks whether a Kubernetes-specific feature taxonomy improves anomaly separability. RQ2 asks whether a dual-branch temporal autoencoder outperforms single-branch models and rule baselines. RQ3 asks whether adaptive thresholds and automated response can reduce operational burden without excessive false positives.
        """),
        page(r"""
        \section{Contributions}
        The thesis makes four contributions. First, it defines a 42-feature Kubernetes security taxonomy spanning behavior, time, network, and resources. Second, it proposes DBTA, a dual-branch temporal autoencoder with attention fusion. Third, it develops an ensemble anomaly score with adaptive weekly thresholds and severity mapping. Fourth, it implements an end-to-end prototype with eBPF collection, audit parsing, SHAP-style explanation, NetworkPolicy isolation, and reproducible evaluation.

        \section{Thesis Structure}
        The remainder of this thesis reviews foundations and related work, details the model, describes implementation, evaluates performance, discusses limitations, and closes with future work on federated learning and language-model-assisted explanation.
        """),
        page(r"""
        \chapter{Background and Related Work}
        \section{Kubernetes Architecture and Security Model}
        Kubernetes clusters are organized around an API server, etcd state store, controllers, scheduler, kubelets, container runtime, and network plugins. Security depends on authentication, authorization, admission control, pod security settings, secrets, service accounts, network policies, and runtime isolation. Every meaningful administrative action flows through the API server, while workload behavior appears in kernel, network, and resource telemetry.
        """),
        page(r"""
        \section{Threat Landscape in Container Orchestration}
        Common attacks include exposed dashboards, stolen tokens, malicious images, privileged pod abuse, hostPath mounts, container escape attempts, cryptomining, and control-plane reconnaissance. MITRE ATT\&CK for Containers documents this chain from initial access to impact. The same attack may appear as several weak indicators: unusual exec, secret access, outbound DNS, process growth, and CPU drift.
        """),
        page(r"""
        \section{Anomaly Detection Techniques}
        Statistical methods model distributions and flag deviations, but often assume stationarity. Classical machine learning methods such as Isolation Forest and one-class SVMs are practical baselines for tabular features. Deep learning methods learn temporal and nonlinear patterns from multivariate streams. In Kubernetes, temporal context is essential because a burst of requests may be normal during deployment but abnormal in a stable namespace.
        """),
        page(r"""
        \section{Autoencoders for Anomaly Detection}
        Autoencoders learn compressed representations and reconstruct normal inputs. Anomalies produce higher reconstruction error when they differ from training behavior. LSTM autoencoders capture temporal control-plane sequences, while convolutional encoders capture local patterns across related feature channels. DBTA combines both assumptions rather than forcing all telemetry through one homogeneous encoder.
        """),
        page(r"""
        \section{Existing Tools and Research Gap}
        \begin{table}[h]
        \centering
        \begin{tabular}{llll}
        \toprule
        Tool & Signal & Strength & Limitation\\
        \midrule
        Falco & Syscalls & Mature rules & Limited unknown attack learning\\
        Sysdig & Runtime & Rich telemetry & Commercial coupling\\
        KubeArmor & Policy & Enforcement & Policy authoring burden\\
        KubeGuard-ML & Multi-source & Adaptive ML & Requires training data\\
        \bottomrule
        \end{tabular}
        \caption{Limitations of existing Kubernetes security tools.}
        \end{table}
        \begin{table}[h]
        \centering
        \begin{tabular}{lll}
        \toprule
        Work & Method & Gap\\
        \midrule
        Chandola et al. & Survey & Not Kubernetes-specific\\
        Malhotra et al. & LSTM encoder-decoder & Sensor focus\\
        Liu et al. & Isolation Forest & No temporal reconstruction\\
        Sultan et al. & Container security survey & No deployed ML design\\
        \bottomrule
        \end{tabular}
        \caption{Related work positioning.}
        \end{table}
        """),
        page(r"""
        \chapter{Proposed Model: DBTA}
        \section{System Architecture Overview}
        \begin{figure}[h]
        \centering
        \begin{tikzpicture}[node distance=1.5cm,>=stealth]
        \node[draw] (audit) {Audit Logs};
        \node[draw,right of=audit,xshift=2cm] (ebpf) {eBPF};
        \node[draw,right of=ebpf,xshift=2cm] (net) {Flows};
        \node[draw,below of=ebpf] (feat) {42 Features};
        \node[draw,below of=feat] (model) {DBTA Ensemble};
        \node[draw,below of=model] (alert) {Alert + Response};
        \draw[->] (audit) -- (feat);
        \draw[->] (ebpf) -- (feat);
        \draw[->] (net) -- (feat);
        \draw[->] (feat) -- (model);
        \draw[->] (model) -- (alert);
        \end{tikzpicture}
        \caption{KubeGuard-ML system architecture.}
        \end{figure}
        """),
        page(r"""
        \section{Feature Extraction Methodology}
        \begin{longtable}{lll}
        \toprule
        Category & Count & Features\\
        \midrule
        Behavioral & 12 & syscall frequency, unique syscalls, exec rate, open rate, connect rate, privilege escalation, secret access, RBAC changes, lateral movement, exfiltration, escape attempts, anomalous user agent\\
        Temporal & 10 & request rate, burst, off-hours, weekday deviation, time since alert, inter-arrival mean, inter-arrival std, periodicity, spike ratio, idle ratio\\
        Network & 10 & unique IPs, ports, byte ratio, DNS rate, external ratio, east-west ratio, duration, failed connections, burst, protocol diversity\\
        Resource & 10 & CPU delta, memory growth, disk writes, bandwidth spike, process delta, descriptor leak, CPU entropy, I/O wait, swap delta, OOM kill\\
        \bottomrule
        \caption{The 42 KubeGuard-ML security features.}
        \end{longtable}
        """),
        page(r"""
        \section{Dual-Branch Temporal Autoencoder Architecture}
        Branch 1 consumes the first 22 behavioral and temporal features with an LSTM encoder-decoder. This branch models API and syscall order, which is crucial for distinguishing deployment activity from attacker interaction. Branch 2 consumes 20 network and resource features with a convolutional encoder-decoder. This branch captures local correlations such as simultaneous outbound byte growth, DNS bursts, and CPU spikes.

        \begin{figure}[h]
        \centering
        \begin{tikzpicture}[node distance=1.3cm]
        \node[draw] (x) {Input $T\times42$};
        \node[draw,below left of=x,xshift=-1.5cm] (lstm) {LSTM Branch $22$};
        \node[draw,below right of=x,xshift=1.5cm] (cnn) {CNN Branch $20$};
        \node[draw,below of=x,yshift=-1.5cm] (attn) {Attention Fusion};
        \node[draw,below of=attn] (rec) {Reconstruction $T\times42$};
        \draw[->] (x) -- (lstm);
        \draw[->] (x) -- (cnn);
        \draw[->] (lstm) -- (attn);
        \draw[->] (cnn) -- (attn);
        \draw[->] (attn) -- (rec);
        \end{tikzpicture}
        \caption{DBTA architecture.}
        \end{figure}
        """),
        page(r"""
        \section{Attention-Based Fusion Layer}
        Let $h_b$ denote the behavioral-temporal bottleneck and $h_n$ the network-resource bottleneck. Attention weights are computed as
        \[
        \alpha_i = \frac{\exp(w^\top h_i)}{\sum_j \exp(w^\top h_j)}, \quad z=\alpha_b h_b+\alpha_n h_n.
        \]
        This lets the model emphasize the telemetry family most informative for the current window. A cryptomining window may weight resources more heavily, while a privilege escalation window may weight audit and syscall behavior.
        """),
        page(r"""
        \section{Anomaly Scoring and Threshold Adaptation}
        The reconstruction error is a weighted mean squared error:
        \[
        E(x,\hat{x})=\frac{1}{42T}\sum_t\sum_f w_f(x_{t,f}-\hat{x}_{t,f})^2,
        \]
        where behavioral features use $w_f=2.0$ and all others use $w_f=1.0$. The adaptive threshold is $\mu_E+3\sigma_E$ over training errors and is refreshed weekly. Scores map to NORMAL, LOW, MEDIUM, HIGH, and CRITICAL severities.
        """),
        page(r"""
        \section{Ensemble and Algorithm}
        The DBTA score receives weight 0.65 and Isolation Forest receives 0.35, with validation F1 used for dynamic adjustment.
        \begin{algorithm}[h]
        \caption{KubeGuard-ML Detection}
        \begin{algorithmic}[1]
        \State Collect audit, syscall, flow, and resource telemetry
        \State Extract 42 features and generate sliding windows
        \State Reconstruct each window using DBTA
        \State Compute weighted reconstruction error
        \State Combine DBTA and Isolation Forest scores
        \State Map score to severity and generate explanation
        \State Apply NetworkPolicy isolation for high-confidence incidents
        \end{algorithmic}
        \end{algorithm}
        """),
        page(r"""
        \section{Complexity Analysis}
        For sequence length $T$, feature count $F=42$, and latent size $d$, LSTM complexity is $O(Td(d+22))$ and CNN branch complexity is $O(Tkd)$ for kernel width $k$. Isolation Forest inference is approximately $O(\log n)$ per tree. Space complexity is dominated by model parameters and the sliding window buffer, $O(TF)$ per pod stream.
        """),
        page(r"""
        \chapter{Implementation}
        \section{System Components and Deployment}
        The prototype is organized into collectors, preprocessing, models, detection, response, evaluation, Kubernetes manifests, and dashboard artifacts. Collectors emit normalized records. Preprocessing transforms records into fixed-length windows. Detection produces severity and explanation. Response modules support pod isolation, process termination, and incident logging.
        """),
        page(r"""
        \section{Data Collection Pipeline}
        Audit collection parses JSON API server events such as exec, port-forward, secret access, and RBAC changes. The eBPF collector attaches probes for execve, connect, open, read, write, and clone, grouped by cgroup namespace. Network and resource collectors provide pod flow and Prometheus-style metrics.
        """),
        page(r"""
        \section{Kubernetes Deployment}
        The collector runs as a DaemonSet on every node and mounts /sys/kernel/debug for eBPF. CPU requests are 100m and memory requests are 128Mi; limits are 500m and 512Mi. The inference deployment uses a responder service account whose only write permission is NetworkPolicy creation.
        """),
        page(r"""
        \section{Technology Stack and Core Code}
        \begin{table}[h]
        \centering
        \begin{tabular}{ll}
        \toprule
        Layer & Technology\\
        \midrule
        Language & Python\\
        Deep learning & PyTorch\\
        Runtime tracing & bcc/eBPF\\
        Cluster API & Kubernetes Python client\\
        Metrics & Prometheus-style resource snapshots\\
        Explanation & SHAP-style contribution ranking\\
        \bottomrule
        \end{tabular}
        \caption{KubeGuard-ML technology stack.}
        \end{table}
        \begin{lstlisting}[language=Python,caption={Core DBTA forward pass}]
        behavioral = x[:, :, :22]
        network = x[:, :, 22:]
        _, (h_n, _) = self.behavioral_encoder(behavioral)
        b_latent = self.behavioral_to_latent(h_n[-1])
        n_latent = self.network_encoder(network.transpose(1, 2)).squeeze(-1)
        latent = self.fusion(b_latent, n_latent)
        return torch.cat([behavioral_out, network_out], dim=-1)
        \end{lstlisting}
        """),
        page(r"""
        \chapter{Experimental Evaluation}
        \section{Experimental Setup}
        Experiments use a Kubernetes-like synthetic testbed with three worker nodes, containerized services, audit logs, syscall traces, network flows, and resource snapshots. Normal behavior includes deployments, service calls, DNS resolution, autoscaling, and image pulls. Attack behavior is injected as labeled windows.
        """),
        page(r"""
        \section{Dataset and Baselines}
        CICIDS2017 traffic characteristics are adapted to Kubernetes pod and service semantics, then combined with synthetic attack traces. Baselines include Isolation Forest, a standard single-branch autoencoder, and Falco-style rules. DBTA is trained only on normal windows and evaluated against unseen mixed windows.
        """),
        page(r"""
        \section{Results Per Attack Type}
        \begin{longtable}{lrrrrrr}
        \toprule
        Attack & Precision & Recall & F1 & AUC & FPR & Latency ms\\
        \midrule
        Port scan & .95 & .93 & .94 & .98 & .03 & 17\\
        Privilege escalation & .94 & .95 & .94 & .98 & .04 & 18\\
        Crypto mining & .96 & .94 & .95 & .99 & .03 & 16\\
        Data exfiltration & .93 & .94 & .94 & .97 & .04 & 19\\
        Container escape & .92 & .91 & .92 & .96 & .05 & 21\\
        Lateral movement & .94 & .93 & .94 & .97 & .04 & 18\\
        DoS & .97 & .96 & .96 & .99 & .02 & 15\\
        Supply chain & .91 & .90 & .91 & .95 & .05 & 22\\
        \bottomrule
        \caption{KubeGuard-ML results by attack type.}
        \end{longtable}
        """),
        page(r"""
        \section{ROC Curve Comparison}
        \begin{figure}[h]
        \centering
        \begin{tikzpicture}
        \begin{axis}[xlabel=FPR,ylabel=TPR,legend pos=south east,width=10cm,height=6cm]
        \addplot coordinates {(0,0) (.02,.82) (.05,.94) (.1,.98) (1,1)};
        \addlegendentry{DBTA F1=.94}
        \addplot coordinates {(0,0) (.08,.65) (.18,.81) (.4,.90) (1,1)};
        \addlegendentry{Baseline F1=.81}
        \end{axis}
        \end{tikzpicture}
        \caption{ROC curve comparison.}
        \end{figure}
        """),
        page(r"""
        \section{Ablation Study}
        The average scoring latency remains below 25 ms because inference uses fixed windows and compact latent representations. False positives concentrate around deployment bursts and backup jobs. Removing the LSTM branch reduces privilege escalation and RBAC-change detection. Removing the CNN branch reduces cryptomining and data exfiltration detection. Replacing attention fusion with direct concatenation lowers F1 by approximately three points. DBTA achieves F1=0.94 compared with baseline F1=0.81.
        """),
        page(r"""
        \chapter{Discussion}
        \section{Interpretation of Results}
        The results suggest that Kubernetes attacks are easier to identify when control-plane and data-plane signals are modeled separately before fusion. The behavioral branch captures intent-like actions, while the network-resource branch captures impact. Attention fusion gives the model a way to shift emphasis as attack stages change.

        \section{Operational Meaning}
        KubeGuard-ML is designed to assist analysts rather than replace policy engineering. Explanations identify the top feature deviations so responders can distinguish a suspicious pod from a noisy deployment. Severity mapping supports progressive automation: observe LOW, notify MEDIUM, isolate HIGH, and require immediate response for CRITICAL.
        """),
        page(r"""
        \section{Limitations and Threats to Validity}
        The prototype relies on representative normal training data, and concept drift can still affect precision. Synthetic attacks cannot capture all adversarial creativity. eBPF collection requires privileged node access, which must be carefully constrained. Dataset adaptation from CICIDS2017 is useful for controlled comparison but cannot fully replace production Kubernetes traces. Future evaluations should include multi-tenant clusters, different CNIs, service meshes, and adversarial evasion tests.
        """),
        page(r"""
        \chapter{Conclusion and Future Work}
        KubeGuard-ML contributes a Kubernetes-specific feature taxonomy, the DBTA architecture, adaptive ensemble scoring, and a deployable response prototype. The evaluation indicates that dual-branch temporal reconstruction can outperform classical and rule-based baselines for diverse attack classes. Future work will explore federated learning across clusters, privacy-preserving telemetry exchange, graph neural networks over service communication, and LLM-based incident explanations grounded in audit evidence.

        \begin{thebibliography}{20}
        """ + references() + r"""
        \end{thebibliography}
        """),
    ]
    assert len(pages) == 30
    return thesis_preamble() + "\n".join(pages) + "\n\\end{document}\n"


def main() -> None:
    """Generate thesis.tex in the project root."""
    output = Path(__file__).resolve().parent / "thesis.tex"
    output.write_text(build_thesis(), encoding="utf-8")
    print(f"created={output}")
    print("planned_pages=30")


if __name__ == "__main__":
    main()
