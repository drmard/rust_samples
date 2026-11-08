use clap::Parser;
use comfy_table::{Cell, Color, Table};
use git2::{DiffOptions, Repository};
use llama_cpp::{LlamaModel, LlamaParams, SessionParams, standard_sampler};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::Path;
use tree_sitter::{Node, Parser as TSParser};

#[derive(Parser, Debug)]
#[command(author, version, about = "Local AI-powered static analyzer for RISC-V assembly and C on Linux")]
struct Args {
    /// path to local Linux kernel Git repository
    #[arg(short, long, default_value = ".")]
    repo_path: String,

    /// path to a local .gguf model (for example, qwen2.5-coder-7b-instruct.gguf)
    #[arg(short, long)]
    model_path: String,
}

#[derive(Serialize, Deserialize, Debug)]
struct AiAnalysisResponse {
    status: String, // "OK" or "WARNING"
    issue_description: String,
    suggested_fix: String,
}

struct ModifiedFunction {
    file_path: String,
    function_name: String,
    source_code: String,
}

fn main() {
    let args = Args::parse();

    println!("Loading a local GGUF model: {}...", args.model_path);
    
    // initializing the llama.cpp model parameters
    let mut model_params = LlamaParams::default();
    model_params.n_gpu_layers = 32;

    let model = match LlamaModel::load_from_file(&args.model_path, model_params) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("Error loading GGUF model: {:?}", e);
            return;
        }
    };

    println!("Git repository analysis: {}", args.repo_path);
    let modified_locations = match get_git_modified_lines(&args.repo_path) {
        Ok(locs) => locs,
        Err(e) => {
            eprintln!("Git read error: {}", e);
            return;
        }
    };

    if modified_locations.is_empty() {
        println!("No changes found (git diff is empty)");
        return;
    }

    let mut functions_to_analyze = Vec::new();
    for (file_path, lines) in modified_locations {
        if file_path.ends_with(".c") || file_path.ends_with(".h") {
            let full_path = Path::new(&args.repo_path).join(&file_path);
            if let Ok(source) = std::fs::read_to_string(&full_path) {
                let funcs = extract_modified_functions(&source, &lines, &file_path);
                functions_to_analyze.extend(funcs);
            }
        }
    }

    if functions_to_analyze.is_empty() {
        println!("The changes did not affect the structures of C functions");
        return;
    }

    let mut table = Table::new();
    table.set_header(vec!["File", "Function", "Status", "Problem / Recommendation"]);

    for func in functions_to_analyze {
        println!("The model analyzes the function: {}...", func.function_name);

        // We are incorporating rigorous requirements for the analysis of embedded RISC-V assembly code
        let prompt = format!(
            "<|im_start|>system\n\
            You are a specialized AI linter for Linux kernel performance, focused on the RISC-V architecture.\n\
            Analyze C code and inline `asm volatile` assembly blocks for low-level defects.\n\n\
            ANALYSIS CRITERIA for `asm volatile` and RISC-V:\n\
            1. Excessive Memory Clobbers: Check the `\"memory\"` modifier in your assembly code. If an instruction does not write to memory (for example, reading a CSR or performing a mathematical operation), the `\"memory\"` modifier will force the compiler to flush all registers to RAM, effectively destroying any optimizations\n\
            2. Suboptimal barriers: Using heavy `fence` instructions instead of lightweight acquire/release (.aq/.rl) atomics.\n\
            3. Misaligned access: Dereferencing pointers without using `get_unaligned()` macros within the RISC-V kernel triggers slow emulation via the SBI.\n\
            4. Non-utilization of extensions: Consider whether assembly loops can be replaced with vector extensions (RVV) or bit-manipulation instructions (Bitmanip). \n\
            .\n\n\
            Output the result STRICTLY in a valid JSON format (without any markdown formatting such as ```json):\n\
            {{\n\
              \"status\": \"WARNING\" or \"OK\",\n\
              \"issue_description\": \"a detailed description of the problem\",\n\
              \"suggested_fix\": \"corrected version of asm volatile or C code\"\n\
            }}<|im_end|>\n\
            <|im_start|>user\n\
            Analyze this code for the RISC-V architecture:\n\n\
            {}\n\
            <|im_end|>\n\
            <|im_start|>assistant\n", 
            func.source_code
        );

        // We create an execution session for a specific prompt
        let mut session_params = SessionParams::default();

        session_params.n_ctx = 2048; // Context window size
        let mut session = model.create_session(session_params).unwrap();

        // Pass the prompt to the session
        session.advance_context_with_tokens(&model.tokenize(&prompt, true)).unwrap();

        // Configuring the base generation sampler
        let mut sampler = standard_sampler();
        let mut raw_json_response = String::new();

        // Real-time token generation cycle until the end-of-sequence (EOS) token is produced
        while let Some(token) = session.generate_next_token(&mut sampler).unwrap() {
            if model.is_eos_token(token) {
                break;
            }
            let piece = model.token_to_piece(token);
            raw_json_response.push_str(&piece);
            
            // Protection against infinite output
            if raw_json_response.len() > 4096 { break; }
        }

        // Clean up potential Markdown blocks, in case the model ignored instructions and added them anyway
        let clean_json = raw_json_response
            .replace("```json", "")
            .replace("```", "")
            .trim()
            .to_string();

        match serde_json::from_str::<AiAnalysisResponse>(&clean_json) {
            Ok(ai_report) => {
                let status_cell = if ai_report.status == "WARNING" {
                    Cell::new("WARNING").fg(Color::Yellow)
                } else {
                    Cell::new("OK").fg(Color::Green)
                };

                let report_text = if ai_report.status == "WARNING" {
                    format!("{}\n\n Proposed solution:\n{}", ai_report.issue_description, ai_report.suggested_fix)
                } else {
                    ai_report.issue_description
                };

                table.add_row(vec![
                    Cell::new(&func.file_path),
                    Cell::new(&func.function_name),
                    status_cell,
                    Cell::new(&report_text),
                ]);
            }
            Err(e) => {
                table.add_row(vec![
                    Cell::new(&func.file_path),
                    Cell::new(&func.function_name),
                    Cell::new("ERROR").fg(Color::Red),
                    Cell::new(&format!("The raw AI response violated the JSON format: {}\nResponse: {}", e, clean_json)),
                ]);
            }
        }
    }

    println!("\n PERFORMANCE STATIC ANALYSIS REPORT:");
    println!("{}", table);
}

fn get_git_modified_lines(repo_path: &str) -> Result<Vec<(String, HashSet<usize>)>, git2::Error> {
    let repo = Repository::open(repo_path)?;
    let mut opts = DiffOptions::new();
    let diff = repo.diff_index_to_workdir(None, Some(&mut opts))?;
    let mut results = std::collections::HashMap::new();

    diff.foreach(
        &mut |delta, _| {
            if let Some(path) = delta.new_file().path() {
                results.entry(path.to_string_lossy().into_owned()).or_insert(HashSet::new());
            }
            true
        },
        None,
        None,
        Some(&mut |delta, hunk| {
            if let Some(path) = delta.new_file().path() {
                let file_str = path.to_string_lossy().into_owned();
                if let Some(set) = results.get_mut(&file_str) {
                    let start = hunk.new_start() as usize;
                    let end = start + hunk.new_lines() as usize;
                    for line in start..end {
                        set.insert(line);
                    }
                }
            }
            true
        }),
    )?;

    Ok(results.into_iter().filter(|(_, lines)| !lines.is_empty()).collect())
}

fn extract_modified_functions(source: &str, modified_lines: &HashSet<usize>, file_path: &str) -> Vec<ModifiedFunction> {
    let mut parser = TSParser::new();
    parser.set_language(&tree_sitter_c::LANGUAGE.into()).expect("C-grammar error");
    let tree = parser.parse(source, None).unwrap();
    let mut functions = Vec::new();
    find_functions(tree.root_node(), source, modified_lines, file_path, &mut functions);
    functions
}

fn find_functions(node: Node, source: &str, modified_lines: &HashSet<usize>, file_path: &str, out: &mut Vec<ModifiedFunction>) {
    if node.kind() == "function_definition" {
        let start_line = node.start_position().row + 1;
        let end_line = node.end_position().row + 1;
        let is_modified = (start_line..=end_line).any(|l| modified_lines.contains(&l));

        if is_modified {
            let mut func_name = "unknown_function".to_string();
            if let Some(declarator) = node.child_by_field_name("declarator") {
                if let Ok(text) = declarator.utf8_text(source.as_bytes()) {
                    func_name = text.split('(').next().unwrap_or(text).trim().to_string();
                }
            }
            if let Ok(func_code) = node.utf8_text(source.as_bytes()) {
                out.push(ModifiedFunction {
                    file_path: file_path.to_string(),
                    function_name: func_name,
                    source_code: func_code.to_string(),
                });
            }
        }
    }

    let mut cursor = node.walk();
    for child in node.children(&mut cursor) {
        find_functions(child, source, modified_lines, file_path, out);
    }
}
